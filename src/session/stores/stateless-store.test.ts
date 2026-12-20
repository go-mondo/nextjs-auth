import { serialize } from 'cookie';
import { getIronSession } from 'iron-session';
import { describe, expect, it } from 'vitest';
import { getSecrets } from '../../crypto/secrets';
import { type CookieStore, HttpCookieStore } from '../../http/cookies';
import { createTestConfig, testSecret } from '../../test-utils';
import { fromTokenEndpointResponse, Session, toPublicSession } from '../model';
import { epoch } from '../utils';
import {
  COOKIE_LIMIT_BYTES,
  SESSION_COOKIE_HEADER_LIMIT_BYTES,
  SealedCookies,
} from './sealed-cookies';
import {
  NewStatelessSessionStore,
  sessionStoreFactory,
} from './stateless-store';

const NAMES = {
  session: '__Host-Mondo.Session',
  authorization: '__Host-Mondo.Authorization',
  authentication: '__Host-Mondo.Authentication',
};

describe('NewStatelessSessionStore', () => {
  it('is created by the factory', () => {
    expect(
      sessionStoreFactory(createTestConfig(), () => new Jar()),
    ).toBeInstanceOf(NewStatelessSessionStore);
  });

  it('seals a session into three bound cookies with bounded maxAge and reads it back', async () => {
    const jar = new Jar();
    const config = createTestConfig();
    const session = createSession();

    await new NewStatelessSessionStore(config, () => jar).set(session);

    expect(jar.names()).toEqual([
      NAMES.session,
      NAMES.authorization,
      NAMES.authentication,
    ]);
    for (const write of jar.writes.filter((entry) => entry.value !== '')) {
      expect(write.options).toMatchObject({
        httpOnly: true,
        path: '/',
        secure: true,
        sameSite: 'lax',
        maxAge: config.session.absoluteDuration,
      });
    }
    await expect(
      new NewStatelessSessionStore(config, () => jar).get(),
    ).resolves.toMatchObject({
      user: session.user,
      authorization: session.authorization,
      authentication: session.authentication,
    });
  });

  it('returns undefined without the session cookie', async () => {
    const jar = new Jar();
    await createStore(jar).set(createSession());
    jar.remove(NAMES.session);

    await expect(createStore(jar).get()).resolves.toBeUndefined();
  });

  it('returns undefined for a cookie sealed with another secret', async () => {
    const jar = new Jar();
    await createStore(jar, 'another-secret-another-secret-another').set(
      createSession(),
    );

    await expect(createStore(jar).get()).resolves.toBeUndefined();
  });

  it('keeps reading sessions across secret rotation and retirement of older secrets', async () => {
    const secret1 = 'first-secret-first-secret-first-secret-1';
    const secret2 = 'second-secret-second-secret-second-sec-2';
    const jar1 = new Jar();
    await createStore(jar1, secret1).set(createSession());

    // Rotate in secret2 while keeping secret1: old session still reads.
    await expect(
      createStore(jar1, [secret2, secret1]).get(),
    ).resolves.toMatchObject({ user: { sub: 'user_123' } });

    // Seal a new session during rotation (sealed under secret2's stable ID).
    const jar2 = new Jar();
    await createStore(jar2, [secret2, secret1]).set(createSession());

    // Retire secret1: session sealed with secret2 MUST still unseal!
    await expect(createStore(jar2, [secret2]).get()).resolves.toMatchObject({
      user: { sub: 'user_123' },
    });
  });

  it('rejects legacy unbound cookies without login/purpose/issuer/client binding', async () => {
    const jar = new Jar();
    const session = createSession();
    const parts = {
      [NAMES.session]: {
        user: session.user,
        issuedAt: session.issuedAt,
        updatedAt: session.updatedAt,
        expiresAt: session.expiresAt,
      },
      [NAMES.authorization]: session.authorization,
      [NAMES.authentication]: session.authentication,
    };
    for (const [cookieName, data] of Object.entries(parts)) {
      const sealed = await getIronSession<{ data: unknown }>(jar, {
        cookieName,
        password: getSecrets(createTestConfig()),
      });
      sealed.data = data;
      await sealed.save();
    }

    await expect(createStore(jar).get()).resolves.toBeUndefined();
  });

  it('rejects partial cookie writes and mismatched login parts', async () => {
    const jarA = new Jar();
    const jarB = new Jar();
    await createStore(jarA).set(createSession({ refreshToken: 'r-a' }));
    await createStore(jarB).set(createSession({ refreshToken: 'r-b' }));

    // Partial write: Session from login B paired with Authorization from login A -> rejected
    const mixed = new Jar();
    mixed.set(NAMES.session, jarB.get(NAMES.session)?.value ?? '');
    mixed.set(NAMES.authorization, jarA.get(NAMES.authorization)?.value ?? '');
    mixed.set(
      NAMES.authentication,
      jarB.get(NAMES.authentication)?.value ?? '',
    );
    await expect(createStore(mixed).get()).resolves.toBeUndefined();

    // Missing expected Authorization cookie (partial drop) -> rejected
    const missingAuthz = new Jar();
    missingAuthz.set(NAMES.session, jarA.get(NAMES.session)?.value ?? '');
    missingAuthz.set(
      NAMES.authentication,
      jarA.get(NAMES.authentication)?.value ?? '',
    );
    await expect(createStore(missingAuthz).get()).resolves.toBeUndefined();

    // Swapped purpose: Authentication cookie placed in Authorization slot -> rejected
    const swappedPurpose = new Jar();
    swappedPurpose.set(NAMES.session, jarA.get(NAMES.session)?.value ?? '');
    swappedPurpose.set(
      NAMES.authorization,
      jarA.get(NAMES.authentication)?.value ?? '',
    );
    swappedPurpose.set(
      NAMES.authentication,
      jarA.get(NAMES.authentication)?.value ?? '',
    );
    await expect(createStore(swappedPurpose).get()).resolves.toBeUndefined();
  });

  it('rejects cookies bound to a different issuer or client', async () => {
    const jar = new Jar();
    await new NewStatelessSessionStore(
      createTestConfig({
        issuerBaseURL: 'https://issuer-a.example.com',
        clientId: 'client-a',
      }),
      () => jar,
    ).set(createSession());

    await expect(
      new NewStatelessSessionStore(
        createTestConfig({
          issuerBaseURL: 'https://issuer-b.example.com',
          clientId: 'client-a',
        }),
        () => jar,
      ).get(),
    ).resolves.toBeUndefined();

    await expect(
      new NewStatelessSessionStore(
        createTestConfig({
          issuerBaseURL: 'https://issuer-a.example.com',
          clientId: 'client-b',
        }),
        () => jar,
      ).get(),
    ).resolves.toBeUndefined();
  });

  it('rewrites only the Session cookie on touch so concurrent Authorization refreshes are not clobbered', async () => {
    const jar = new Jar();
    const store = createStore(jar);
    await store.set(createSession({ refreshToken: 'r1' }));
    jar.writes.length = 0;

    await store.touch();

    expect(jar.writes.map((w) => w.name)).toEqual([NAMES.session]);
    await expect(store.get()).resolves.toMatchObject({
      authorization: { refreshToken: 'r1' },
    });
  });

  it('rewrites only the Authorization cookie on updateAuthorization', async () => {
    const jar = new Jar();
    const store = createStore(jar);
    const session = createSession({ refreshToken: 'r1' });
    await store.set(session);
    jar.writes.length = 0;

    if (!session.authorization) {
      throw new Error('Expected session authorization.');
    }
    session.authorization = {
      ...session.authorization,
      refreshToken: 'r2',
    };
    await store.updateAuthorization(session);

    expect(jar.writes.map((w) => w.name)).toEqual([NAMES.authorization]);
    await expect(store.get()).resolves.toMatchObject({
      authorization: { refreshToken: 'r2' },
    });
  });

  it('rejects invalid cookie chunk sizes before splitting', async () => {
    const jar = new Jar();
    const oversized = new SealedCookies(
      { 1: testSecret },
      { path: `/${'a'.repeat(4080)}`, secure: true, httpOnly: true },
    );

    await expect(
      oversized.plan(jar, '__Host-Mondo.Authorization', {
        accessToken: 'x'.repeat(5000),
      }),
    ).rejects.toThrow(/Invalid cookie chunk size/);
  });

  it('splits a part over the cookie limit across cookies that each fit', async () => {
    const jar = new Jar();
    const session = createSession({ refreshToken: 'r'.repeat(6000) });

    await createStore(jar).set(session);

    const pieces = jar
      .names()
      .filter((name) => name.startsWith(`${NAMES.authorization}.`));
    expect(pieces).toEqual([
      `${NAMES.authorization}.0`,
      `${NAMES.authorization}.1`,
      `${NAMES.authorization}.2`,
    ]);
    expect(jar.has(NAMES.authorization)).toBe(false);
    for (const write of jar.writes) {
      expect(
        serialize(write.name, write.value, write.options).length,
      ).toBeLessThanOrEqual(COOKIE_LIMIT_BYTES);
    }
    await expect(createStore(jar).get()).resolves.toMatchObject({
      authorization: session.authorization,
    });
  });

  it('goes back to one cookie when a split part shrinks, clearing its pieces', async () => {
    const jar = new Jar();
    await createStore(jar).set(
      createSession({ refreshToken: 'r'.repeat(6000) }),
    );
    jar.writes.length = 0;

    await createStore(jar).set(createSession());

    expect(jar.has(NAMES.authorization)).toBe(true);
    expect(jar.names().some((name) => name.includes('Authorization.'))).toBe(
      false,
    );
    expect(
      jar.writes
        .filter(
          (write) =>
            write.options?.maxAge === 0 &&
            write.name.startsWith(`${NAMES.authorization}.`),
        )
        .map((write) => write.name),
    ).toEqual(
      expect.arrayContaining([
        `${NAMES.authorization}.0`,
        `${NAMES.authorization}.1`,
        `${NAMES.authorization}.2`,
      ]),
    );
  });

  it('clears the one cookie, and any pieces past the new count, when a part is split', async () => {
    const jar = new Jar();
    await createStore(jar).set(
      createSession({ refreshToken: 'r'.repeat(6000) }),
    );
    jar.set(NAMES.authorization, 'stale');

    await createStore(jar).set(
      createSession({ refreshToken: 'r'.repeat(3000) }),
    );

    expect(jar.has(NAMES.authorization)).toBe(false);
    expect(jar.has(`${NAMES.authorization}.1`)).toBe(true);
    expect(jar.has(`${NAMES.authorization}.2`)).toBe(false);
    await expect(createStore(jar).get()).resolves.toMatchObject({
      authorization: { refreshToken: 'r'.repeat(3000) },
    });
  });

  it('reads only the pieces written together when a later write had fewer', async () => {
    const jar = new Jar();
    await createStore(jar).set(
      createSession({ refreshToken: 'r'.repeat(6000) }),
    );
    const other = new Jar();
    const shorter = createSession({ refreshToken: 's'.repeat(3000) });
    await createStore(other).set(shorter);
    for (const name of other.names()) {
      jar.set(name, other.get(name)?.value ?? '');
    }
    expect(other.has(`${NAMES.authorization}.1`)).toBe(true);
    expect(other.has(`${NAMES.authorization}.2`)).toBe(false);
    jar.set(`${NAMES.authorization}.2`, '7leftover');

    await expect(createStore(jar).get()).resolves.toMatchObject({
      authorization: shorter.authorization,
    });
  });

  it('refuses a session too large for its cookies, leaving every cookie as it was', async () => {
    const jar = new Jar();
    const before = createSession();
    await createStore(jar).set(before);
    jar.writes.length = 0;

    await expect(
      createStore(jar).set(createSession({ refreshToken: 'r'.repeat(60000) })),
    ).rejects.toThrow(/more than 10/);

    expect(jar.writes).toEqual([]);
    await expect(createStore(jar).get()).resolves.toMatchObject({
      authorization: before.authorization,
    });
  });

  it('refuses a session whose cookies together pass the Cookie header limit, leaving every cookie as it was', async () => {
    const jar = new Jar();
    const before = createSession();
    await createStore(jar).set(before);
    jar.writes.length = 0;

    await expect(
      createStore(jar).set(createSession({ refreshToken: 'r'.repeat(10000) })),
    ).rejects.toThrow(
      new RegExp(`more than ${SESSION_COOKIE_HEADER_LIMIT_BYTES}`),
    );

    expect(jar.writes).toEqual([]);
    await expect(createStore(jar).get()).resolves.toMatchObject({
      authorization: before.authorization,
    });
  });

  it('keeps a split session within the Cookie header limit', async () => {
    const jar = new Jar();
    await createStore(jar).set(
      createSession({ refreshToken: 'r'.repeat(6000) }),
    );

    const header = jar
      .names()
      .map((name) => `${name}=${jar.get(name)?.value}`)
      .join('; ');
    expect(header.length).toBeLessThanOrEqual(
      SESSION_COOKIE_HEADER_LIMIT_BYTES,
    );
  });

  it('deletes every cookie and piece of a session', async () => {
    const jar = new Jar();
    await createStore(jar).set(
      createSession({ refreshToken: 'r'.repeat(6000) }),
    );

    await createStore(jar).delete();

    expect(jar.names()).toEqual([]);
    await expect(createStore(jar).get()).resolves.toBeUndefined();
  });

  it('deletes the pieces past one the browser dropped', async () => {
    const jar = new Jar();
    await createStore(jar).set(
      createSession({ refreshToken: 'r'.repeat(6000) }),
    );
    expect(jar.has(`${NAMES.authorization}.2`)).toBe(true);
    jar.remove(`${NAMES.authorization}.1`);

    await createStore(jar).delete();

    expect(jar.names()).toEqual([]);
  });

  it('expires the unsuffixed cookie unconditionally when writing chunks so cross-site form_post replacement logins succeed', async () => {
    // Login 1 wrote a single unsuffixed Authorization cookie into the browser jar.
    const browserJar = new Jar();
    await createStore(browserJar).set(createSession({ refreshToken: 'short' }));
    expect(browserJar.has(NAMES.authorization)).toBe(true);

    // Cross-site `form_post` callback omits existing SameSite=Lax session cookies
    // on the incoming request, so the callback sees an empty request cookie jar.
    const callbackJar = new Jar();
    const replacement = createSession({ refreshToken: 'r'.repeat(6000) });
    await createStore(callbackJar).set(replacement);

    // The Set-Cookie writes from the callback must expire the unsuffixed Authorization cookie.
    expect(
      callbackJar.writes.some(
        (write) =>
          write.name === NAMES.authorization && write.options?.maxAge === 0,
      ),
    ).toBe(true);

    // Apply all Set-Cookie headers from the callback response onto the browser jar.
    for (const write of callbackJar.writes) {
      browserJar.set(write.name, write.value, write.options);
    }

    // On the next GET, the browser sends only the replacement session's cookies and reads cleanly.
    expect(browserJar.has(NAMES.authorization)).toBe(false);
    await expect(createStore(browserJar).get()).resolves.toMatchObject({
      authorization: { refreshToken: 'r'.repeat(6000) },
    });
  });

  it('expires unseen numbered cookies when a cross-site form_post replacement shrinks from chunks to a whole cookie or fewer chunks', async () => {
    // Login 1 wrote a 3-chunk Authorization (`.0`, `.1`, `.2`) into the browser jar.
    const browserJar = new Jar();
    await createStore(browserJar).set(
      createSession({ refreshToken: 'a'.repeat(6000) }),
    );
    expect(browserJar.has(`${NAMES.authorization}.0`)).toBe(true);
    expect(browserJar.has(`${NAMES.authorization}.1`)).toBe(true);
    expect(browserJar.has(`${NAMES.authorization}.2`)).toBe(true);

    // Case 1: Split-to-whole replacement during cross-site `form_post` (callback sees empty jar).
    const splitToWholeCallback = new Jar();
    await createStore(splitToWholeCallback).set(
      createSession({ refreshToken: 'short-new-token' }),
    );
    for (const write of splitToWholeCallback.writes) {
      browserJar.set(write.name, write.value, write.options);
    }

    expect(browserJar.has(NAMES.authorization)).toBe(true);
    expect(browserJar.has(`${NAMES.authorization}.0`)).toBe(false);
    expect(browserJar.has(`${NAMES.authorization}.1`)).toBe(false);
    expect(browserJar.has(`${NAMES.authorization}.2`)).toBe(false);
    const cookieHeaderAfterWhole = browserJar
      .names()
      .map((name) => `${name}=${browserJar.get(name)?.value}`)
      .join('; ');
    expect(cookieHeaderAfterWhole.length).toBeLessThanOrEqual(
      SESSION_COOKIE_HEADER_LIMIT_BYTES,
    );
    await expect(createStore(browserJar).get()).resolves.toMatchObject({
      authorization: { refreshToken: 'short-new-token' },
    });

    // Case 2: Fewer-chunks transition (3 chunks -> 2 chunks) during cross-site `form_post`.
    await createStore(browserJar).set(
      createSession({ refreshToken: 'b'.repeat(6000) }),
    );
    expect(browserJar.has(`${NAMES.authorization}.2`)).toBe(true);

    const fewerChunksCallback = new Jar();
    await createStore(fewerChunksCallback).set(
      createSession({ refreshToken: 'c'.repeat(3000) }),
    );
    for (const write of fewerChunksCallback.writes) {
      browserJar.set(write.name, write.value, write.options);
    }

    expect(browserJar.has(`${NAMES.authorization}.0`)).toBe(true);
    expect(browserJar.has(`${NAMES.authorization}.1`)).toBe(true);
    expect(browserJar.has(`${NAMES.authorization}.2`)).toBe(false);
    await expect(createStore(browserJar).get()).resolves.toMatchObject({
      authorization: { refreshToken: 'c'.repeat(3000) },
    });
  });

  it('preserves provider extensions across set, touch, and get while keeping them out of toPublicSession', async () => {
    const jar = new Jar();
    const store = createStore(jar);
    const { createIdToken } = await import('../../test-utils');
    const session = fromTokenEndpointResponse({
      id_token: createIdToken(),
      access_token: 'access-token',
      expires_in: 600,
      refresh_token: 'refresh-token',
      vendor_claim: 'preserved-value',
    });

    await store.set(session);
    await expect(store.get()).resolves.toMatchObject({
      extensions: { vendor_claim: 'preserved-value' },
    });

    await store.touch();
    const afterTouch = await store.get();
    expect(afterTouch?.extensions).toEqual({
      vendor_claim: 'preserved-value',
    });
    expect(toPublicSession(afterTouch)).not.toHaveProperty('extensions');
  });

  it('rejects writing a replacement session when combined with remaining pending transaction cookies it exceeds the auth Cookie header budget', async () => {
    const jar = new Jar();
    // Two remaining pending login transaction cookies from other tabs (~3,600 bytes).
    jar.set('__Host-Mondo.Verification.0123456789ab', 't'.repeat(1800));
    jar.set('__Host-Mondo.Verification.abcdef012345', 't'.repeat(1800));
    jar.writes.length = 0;

    const store = createStore(jar);
    const largeSession = createSession({
      // Session alone fits under 12 KB (~11.2 KB), but combined with the two
      // remaining transaction cookies exceeds the 14 KB auth Cookie header budget.
      refreshToken: 'r'.repeat(7000),
    });

    await expect(store.set(largeSession)).rejects.toThrow(
      /combined with pending login cookies/i,
    );
    expect(jar.writes).toEqual([]);
  });

  it('does not double-count a transaction cookie already cleared on the same HttpCookieStore response', async () => {
    const config = createTestConfig();
    const request = new Request('https://app.example.com/auth/callback', {
      headers: {
        cookie: [
          `__Host-Mondo.Verification.0123456789ab=${'t'.repeat(2000)}`,
          `__Host-Mondo.Verification.abcdef012345=${'t'.repeat(1800)}`,
        ].join('; '),
      },
    });
    const response = new Response();
    const cookies = new HttpCookieStore(request, response);

    // Simulate callback consuming the first transaction cookie before writing the session.
    cookies.set('__Host-Mondo.Verification.0123456789ab', '', { maxAge: 0 });

    const store = new NewStatelessSessionStore(config, () => cookies);
    const largeSession = createSession({
      refreshToken: 'r'.repeat(7000),
    });

    await expect(store.set(largeSession)).resolves.toBeUndefined();
    expect(response.headers.getSetCookie().length).toBeGreaterThan(1);
  });
});

/** A browser's cookies for one origin: a write with `maxAge: 0` removes one. */
class Jar implements CookieStore {
  readonly writes: Array<{
    name: string;
    value: string;
    options?: Record<string, unknown>;
  }> = [];
  private readonly cookies = new Map<string, string>();

  get(name: string) {
    const value = this.cookies.get(name);
    return value === undefined ? undefined : { name, value };
  }

  getAll() {
    return [...this.cookies.entries()].map(([name, value]) => ({
      name,
      value,
    }));
  }

  set(...args: unknown[]): void {
    const [name, value, options] =
      typeof args[0] === 'string'
        ? (args as [string, string, Record<string, unknown>?])
        : [
            (args[0] as { name: string }).name,
            (args[0] as { value: string }).value,
            args[0] as Record<string, unknown>,
          ];
    this.writes.push({ name, value, options });
    if (options?.maxAge === 0) {
      this.cookies.delete(name);
    } else {
      this.cookies.set(name, value);
    }
  }

  has(name: string): boolean {
    return this.cookies.has(name);
  }

  remove(name: string): void {
    this.cookies.delete(name);
  }

  names(): string[] {
    return [...this.cookies.keys()];
  }
}

function createStore(jar: Jar, secret?: string | string[]) {
  return new NewStatelessSessionStore(
    createTestConfig(secret ? { secret } : {}),
    () => jar,
  );
}

function createSession(authorization: { refreshToken?: string } = {}) {
  const now = epoch();

  return new Session({
    user: { tnt: 'tenant', sub: 'user_123' },
    issuedAt: now,
    updatedAt: now,
    expiresAt: now + 3600,
    authorization: {
      accessToken: 'access-token',
      expiresAt: now + 600,
      refreshToken: 'refresh-token',
      ...authorization,
    },
    authentication: { idToken: 'id-token' },
  });
}
