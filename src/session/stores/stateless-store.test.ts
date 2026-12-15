import { serialize } from 'cookie';
import { getIronSession } from 'iron-session';
import { describe, expect, it } from 'vitest';
import { getSecrets } from '../../crypto/secrets';
import type { CookieStore } from '../../http/cookies';
import { createTestConfig, testSecret } from '../../test-utils';
import { Session } from '../model';
import { epoch } from '../utils';
import {
  COOKIE_LIMIT_BYTES,
  SEAL_TTL_SECONDS,
  SESSION_COOKIE_HEADER_LIMIT_BYTES,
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

  it('seals a session into three cookies and reads it back', async () => {
    const jar = new Jar();
    const session = createSession();

    await createStore(jar).set(session);

    expect(jar.names()).toEqual([
      NAMES.session,
      NAMES.authorization,
      NAMES.authentication,
    ]);
    for (const write of jar.writes) {
      expect(write.options).toMatchObject({
        httpOnly: true,
        path: '/',
        secure: true,
        sameSite: 'lax',
        maxAge: SEAL_TTL_SECONDS - 60,
      });
    }
    await expect(createStore(jar).get()).resolves.toMatchObject({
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

  it('reads a session sealed with a secret since rotated out of first place', async () => {
    const old = 'an-older-secret-an-older-secret-an-older';
    const jar = new Jar();
    await createStore(jar, old).set(createSession());

    await expect(
      createStore(jar, [testSecret, old]).get(),
    ).resolves.toMatchObject({ user: { sub: 'user_123' } });
  });

  it('reads the cookies iron-session sealed before the store split them', async () => {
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

    await expect(createStore(jar).get()).resolves.toMatchObject({
      user: session.user,
      authorization: session.authorization,
      authentication: session.authentication,
    });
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
        .filter((write) => write.options?.maxAge === 0)
        .map((write) => write.name),
    ).toEqual([
      `${NAMES.authorization}.0`,
      `${NAMES.authorization}.1`,
      `${NAMES.authorization}.2`,
    ]);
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
    // A response with three pieces lands first, then one with two that never saw the third.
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
    // A leftover piece that starts with a digit, which once read as the seal's version.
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

    // Four pieces, within the per-part bound, but more than a request's Cookie header should carry.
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
