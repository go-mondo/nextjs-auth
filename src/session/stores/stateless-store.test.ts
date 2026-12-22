import { serialize } from 'cookie';
import { getIronSession } from 'iron-session';
import { describe, expect, it, vi } from 'vitest';
import { getSecrets } from '../../crypto/secrets';
import { type CookieStore, HttpCookieStore } from '../../http/cookies';
import { createTestConfig, testSecret } from '../../test-utils';
import { transactionStoreFactory } from '../../transactions/store';
import { fromTokenEndpointResponse, Session, toPublicSession } from '../model';
import { epoch } from '../utils';
import { computeOverlayBinding, overlayState } from './overlay-state';
import {
  AUTH_COOKIE_HEADER_LIMIT_BYTES,
  COOKIE_LIMIT_BYTES,
  cookiePairsHeaderBytes,
  REFRESH_COOKIE_HEADER_LIMIT_BYTES,
  SESSION_COOKIE_HEADER_LIMIT_BYTES,
  SealedCookies,
  TOUCH_COOKIE_HEADER_LIMIT_BYTES,
} from './sealed-cookies';
import {
  NewStatelessSessionStore,
  sessionStoreFactory,
} from './stateless-store';

const NAMES = {
  session: '__Host-Mondo.Session',
  authorization: '__Host-Mondo.Authorization',
  authentication: '__Host-Mondo.Authentication',
  touch: '__Host-Mondo.Touch',
  refresh: '__Host-Mondo.Refresh',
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

  it('uses the same base cookie budget for a fresh login and a replacement after rotation', async () => {
    const fresh = new Jar();
    const replaced = new Jar();
    const first = createSession();
    await createStore(replaced).set(first);
    if (!first.authorization) throw new Error('Expected authorization');
    first.authorization.refreshToken = 'r1';
    await createStore(replaced).updateAuthorization(first);

    const target = createSession({
      accessToken: 'a'.repeat(3088),
      refreshToken: 'B-initial',
    });
    target.authentication = { idToken: 'i'.repeat(980) };
    target.user = { tnt: 'tenant', sub: 'B' };
    await createStore(fresh).set(target);
    await createStore(replaced).set(target);
    const bytes = cookiePairsHeaderBytes(fresh.getAll());
    expect(bytes).toBeLessThanOrEqual(SESSION_COOKIE_HEADER_LIMIT_BYTES);
    expect(cookiePairsHeaderBytes(replaced.getAll())).toBe(bytes);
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

  it('writes only the Touch overlay cookie on touch so concurrent refreshes and replacement logins are not clobbered', async () => {
    const jar = new Jar();
    const store = createStore(jar);
    await store.set(createSession({ refreshToken: 'r1' }));
    jar.writes.length = 0;

    await store.touch();

    expect(jar.writes.map((w) => w.name)).toEqual([`${NAMES.touch}.0`]);
    await expect(store.get()).resolves.toMatchObject({
      authorization: { refreshToken: 'r1' },
    });
  });

  it('writes only the Refresh overlay cookie on updateAuthorization', async () => {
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

    expect(jar.writes.map((w) => w.name)).toEqual([`${NAMES.refresh}.0`]);
    await expect(store.get()).resolves.toMatchObject({
      authorization: { refreshToken: 'r2' },
    });
  });

  it('preserves a replacement login when a delayed touch or refresh from a prior login arrives in either response order', async () => {
    const config = createTestConfig();
    const jarA = new Jar();
    const sessionA = createSession({ refreshToken: 'r-a' });
    sessionA.user = { tnt: 'tenant', sub: 'user_a' };
    await new NewStatelessSessionStore(config, () => jarA).set(sessionA);

    // Snapshot A's cookies as seen by two in-flight requests from A before replacement login B finishes.
    const touchJarA = jarA.clone();
    const refreshJarA = jarA.clone();

    await new NewStatelessSessionStore(config, () => touchJarA).touch();

    const loadedA = await new NewStatelessSessionStore(
      config,
      () => refreshJarA,
    ).get();
    if (!loadedA?.authorization) {
      throw new Error('Expected loaded session A.');
    }
    loadedA.authorization = {
      ...loadedA.authorization,
      accessToken: 'refreshed-access-a',
      refreshToken: 'r-a-rotated',
    };
    await new NewStatelessSessionStore(
      config,
      () => refreshJarA,
    ).updateAuthorization(loadedA);

    // Meanwhile, a replacement callback writes login B (different sid and user).
    const callbackJarB = jarA.clone();
    const sessionB = createSession({ refreshToken: 'r-b' });
    sessionB.user = { tnt: 'tenant', sub: 'user_b' };
    await new NewStatelessSessionStore(config, () => callbackJarB).set(
      sessionB,
    );

    const mergeOrders = [
      // Replacement login B arrives first, then delayed partial writes from A arrive last.
      [callbackJarB.writes, refreshJarA.writes, touchJarA.writes],
      // Delayed partial writes from A arrive first, then replacement login B arrives last.
      [refreshJarA.writes, touchJarA.writes, callbackJarB.writes],
    ];

    for (const order of mergeOrders) {
      const browserJar = jarA.clone();
      for (const writes of order) {
        for (const write of writes) {
          browserJar.set(write.name, write.value, write.options);
        }
      }

      const resolved = await createStore(browserJar).get();
      expect(resolved).toMatchObject({
        user: { sub: 'user_b' },
        authorization: { refreshToken: 'r-b' },
      });

      // Subsequent touch and refresh on B cleanly replace any stale overlays with B's sid.
      if (!resolved?.authorization) {
        throw new Error('Expected replacement session B.');
      }
      await createStore(browserJar).touch();
      resolved.authorization = {
        ...resolved.authorization,
        refreshToken: 'r-b-rotated',
      };
      await createStore(browserJar).updateAuthorization(resolved);
      await expect(createStore(browserJar).get()).resolves.toMatchObject({
        user: { sub: 'user_b' },
        authorization: { refreshToken: 'r-b-rotated' },
      });
    }
  });

  it.each([0, 1, 2])(
    'preserves B’s rotation and idle deadline after %i visible A rotations and one late A response',
    async (prior) => {
      vi.useFakeTimers();
      try {
        const config = createTestConfig({ session: { idleDuration: 60 } });
        const store = (jar: Jar) =>
          new NewStatelessSessionStore(config, () => jar);
        const browser = new Jar();
        await store(browser).set(createSession({ refreshToken: 'A' }));
        const update = async (jar: Jar, token: string) => {
          const session = await store(jar).touch();
          if (!session?.authorization) throw new Error('Missing session');
          session.authorization = {
            ...session.authorization,
            accessToken: token,
            refreshToken: token,
          };
          await store(jar).updateAuthorization(session);
        };
        for (let n = 0; n < prior; n++) await update(browser, `A-${n}`);
        const late = browser.clone();
        await update(late, 'rotated-A');
        vi.advanceTimersByTime(2000);
        await store(browser).set(createSession({ refreshToken: 'B' }));
        vi.advanceTimersByTime(40000);
        await update(browser, 'rotated-B');
        for (const w of late.writes) browser.set(w.name, w.value, w.options);
        expect(browser.names()).toHaveLength(7);
        vi.advanceTimersByTime(22000);
        // Verify the cookies on their own, without the original worker's backup.
        const cold = new NewStatelessSessionStore(
          createTestConfig({ session: { idleDuration: 60 } }),
          () => browser,
        );
        await expect(cold.get()).resolves.toMatchObject({
          authorization: {
            accessToken: 'rotated-B',
            refreshToken: 'rotated-B',
          },
        });
        await store(browser).touch();
        // A partial response cannot safely clear a slot reused by another request.
        expect(browser.names()).toHaveLength(7);
        await store(browser).delete();
        expect(browser.names()).toEqual([]);
      } finally {
        vi.useRealTimers();
      }
    },
  );

  it('keeps a large sign-in token when a resource grant only rotates the refresh token', async () => {
    const jar = new Jar();
    const accessToken = 'a'.repeat(2000);
    await createStore(jar).set(
      createSession({ accessToken, refreshToken: 'first' }),
    );
    const store = createStore(jar);
    const session = await store.get();
    if (!session?.authorization) throw new Error('Expected authorization.');
    session.authorization.refreshToken = 'second';
    await store.updateAuthorization(session);

    await expect(createStore(jar).get()).resolves.toMatchObject({
      authorization: { accessToken, refreshToken: 'second' },
    });
  });

  it('rejects an unrenewable refresh token before replacing a usable login', async () => {
    const jar = new Jar();
    await createStore(jar).set(createSession({ refreshToken: 'working' }));
    jar.writes.length = 0;
    await expect(
      createStore(jar).set(createSession({ refreshToken: 'r'.repeat(4000) })),
    ).rejects.toThrow(/Refresh cookie/);
    expect(jar.writes).toHaveLength(0);
    expect((await createStore(jar).get())?.authorization?.refreshToken).toBe(
      'working',
    );
  });

  it('keeps touch size independent of long issuer and client identifiers', async () => {
    const config = createTestConfig({
      issuerBaseURL:
        'https://auth.example.com/realms/production/accounts/tenant-login',
      clientId: 'c'.repeat(80),
    });
    const jar = new Jar();
    const store = new NewStatelessSessionStore(config, () => jar);
    await store.set(createSession());
    await expect(store.touch()).resolves.toMatchObject({
      user: { sub: 'user_123' },
    });
    const touch = jar
      .getAll()
      .find((cookie) => cookie.name.startsWith(`${NAMES.touch}.`));
    if (!touch) throw new Error('Missing touch');
    expect(cookiePairsHeaderBytes([touch])).toBeLessThanOrEqual(
      TOUCH_COOKIE_HEADER_LIMIT_BYTES,
    );
  });

  it('bounds concurrent base login, touch overlay, refresh overlay, and pending transactions within 14 KiB and rejects oversized parts', async () => {
    const config = createTestConfig();

    // Base session A with valid max-sized refreshable authorization (~6.9 KiB <= 7 KiB).
    const jarA = new Jar();
    const sessionA = createSession({ accessToken: 'r'.repeat(4000) });
    await new NewStatelessSessionStore(config, () => jarA).set(sessionA);

    // Delayed touch overlay from A.
    const touchJarA = jarA.clone();
    await new NewStatelessSessionStore(config, () => touchJarA).touch();
    const touchCookie = touchJarA
      .getAll()
      .find((cookie) => cookie.name.startsWith(`${NAMES.touch}.`));
    expect(touchCookie).toBeDefined();
    expect(
      cookiePairsHeaderBytes([
        { name: touchCookie?.name ?? '', value: touchCookie?.value ?? '' },
      ]),
    ).toBeLessThanOrEqual(TOUCH_COOKIE_HEADER_LIMIT_BYTES);

    // Delayed refresh overlay from A near the per-login limit.
    const refreshJarA = jarA.clone();
    const loadedA = await new NewStatelessSessionStore(
      config,
      () => refreshJarA,
    ).get();
    if (!loadedA?.authorization) {
      throw new Error('Expected loaded session A.');
    }
    loadedA.authorization = {
      ...loadedA.authorization,
      accessToken: 'a'.repeat(580),
      refreshToken: 'r'.repeat(100),
    };
    await new NewStatelessSessionStore(
      config,
      () => refreshJarA,
    ).updateAuthorization(loadedA);
    const refreshCookie = refreshJarA
      .getAll()
      .find((cookie) => cookie.name.startsWith(`${NAMES.refresh}.`));
    expect(refreshCookie).toBeDefined();
    expect(
      cookiePairsHeaderBytes([
        { name: refreshCookie?.name ?? '', value: refreshCookie?.value ?? '' },
      ]),
    ).toBeLessThanOrEqual(REFRESH_COOKIE_HEADER_LIMIT_BYTES);

    // Reject an oversized rotation even if we omit the access token.
    const oversizedRefreshJar = jarA.clone();
    loadedA.authorization = {
      ...loadedA.authorization,
      refreshToken: 'a'.repeat(3000),
    };
    await expect(
      new NewStatelessSessionStore(
        config,
        () => oversizedRefreshJar,
      ).updateAuthorization(loadedA),
    ).rejects.toThrow(
      new RegExp(`more than ${REFRESH_COOKIE_HEADER_LIMIT_BYTES}`),
    );
    expect(oversizedRefreshJar.writes).toEqual([]);

    // Oversized replacement base session (> 12 KiB) is rejected atomically without writing.
    const oversizedBaseJar = new Jar();
    const oversizedBase = createSession();
    oversizedBase.authentication = { idToken: 'i'.repeat(9500) };
    await expect(
      new NewStatelessSessionStore(config, () => oversizedBaseJar).set(
        oversizedBase,
      ),
    ).rejects.toThrow(
      new RegExp(`more than ${SESSION_COOKIE_HEADER_LIMIT_BYTES}`),
    );
    expect(oversizedBaseJar.writes).toEqual([]);

    // Replacement base login B near the 7 KiB cap (<= 7,168 B).
    const callbackJarB = jarA.clone();
    const sessionB = createSession({ accessToken: 'b'.repeat(4000) });
    sessionB.user = { tnt: 'tenant', sub: 'user_b' };
    await new NewStatelessSessionStore(config, () => callbackJarB).set(
      sessionB,
    );

    // B has already refreshed and touched when both delayed responses from A arrive.
    const current = createStore(callbackJarB);
    await current.touch();
    sessionB.authorization = {
      accessToken: 'b'.repeat(580),
      refreshToken: 'B'.repeat(100),
      expiresAt: epoch() + 600,
    };
    await current.updateAuthorization(sessionB);
    const combinedJar = new Jar();
    for (const write of [
      ...callbackJarB.writes,
      ...refreshJarA.writes,
      ...touchJarA.writes,
    ]) {
      combinedJar.set(write.name, write.value, write.options);
    }
    for (let slot = 0; slot < 3; slot++) {
      const txName = `__Host-Mondo.Verification.${slot}`;
      combinedJar.set(txName, 't'.repeat(1148 - txName.length - 1));
    }

    expect(combinedJar.names()).toHaveLength(11);
    expect(cookiePairsHeaderBytes(combinedJar.getAll())).toBeLessThanOrEqual(
      AUTH_COOKIE_HEADER_LIMIT_BYTES,
    );
    await expect(createStore(combinedJar).get()).resolves.toMatchObject({
      user: { sub: 'user_b' },
      authorization: { refreshToken: 'B'.repeat(100) },
    });
  });

  it('bounds four generations of reordered updates and recovers the current login after slot reuse', async () => {
    const config = createTestConfig();
    const browser = new Jar();
    const store = (jar: Jar) => new NewStatelessSessionStore(config, () => jar);
    const delayed: Jar[] = [];
    for (const sub of ['A', 'B', 'C', 'D']) {
      const login = createSession({ accessToken: 'a'.repeat(3000) });
      login.user.sub = sub;
      login.authentication = { idToken: 'i'.repeat(980) };
      await store(browser).set(login);
      const response = browser.clone();
      const session = await store(response).touch();
      if (!session?.authorization) throw new Error('Expected a valid login');
      session.authorization.accessToken = sub.repeat(580);
      session.authorization.refreshToken = sub.repeat(100);
      await store(response).updateAuthorization(session);
      delayed.push(response);
    }
    const transactions = transactionStoreFactory(config, browser);
    for (const state of ['a', 'b', 'c']) {
      await transactions.save({
        state: state.repeat(43),
        nonce: 'n'.repeat(43),
        code_verifier: 'v'.repeat(43),
        return_to: `https://app.example.com/search?filter=${'a'.repeat(220)}`,
      });
    }
    for (const response of delayed.reverse()) {
      for (const w of response.writes) browser.set(w.name, w.value, w.options);
      expect(cookiePairsHeaderBytes(browser.getAll())).toBeLessThanOrEqual(
        AUTH_COOKIE_HEADER_LIMIT_BYTES,
      );
      await expect(store(browser).get()).resolves.toMatchObject({
        user: { sub: 'D' },
        authorization: {
          accessToken: 'D'.repeat(580),
          refreshToken: 'D'.repeat(100),
        },
      });
    }
    expect(
      browser.names().filter((name) => /\.(Refresh|Touch)\./.test(name)),
    ).toHaveLength(4);
    await store(browser).delete();
    expect(browser.names()).toHaveLength(3);
  });

  it('never recovers a sealed update from memory for a missing slot or after logout', async () => {
    const config = createTestConfig();
    const jar = new Jar();
    const store = new NewStatelessSessionStore(config, () => jar);
    const session = createSession({ refreshToken: 'initial' });
    await store.set(session);
    if (!session.authorization) throw new Error('Expected authorization');
    session.authorization.refreshToken = 'one';
    await store.updateAuthorization(session);
    const old = jar.clone();
    for (const refreshToken of ['two', 'three']) {
      session.authorization.refreshToken = refreshToken;
      await store.updateAuthorization(session);
    }
    const replay = new NewStatelessSessionStore(config, () => old);
    expect((await replay.get())?.authorization?.refreshToken).toBe('one');
    const second = jar.get(`${NAMES.refresh}.1`);
    if (!second) throw new Error('Expected second rotation');
    old.set(second.name, second.value);
    expect((await replay.get())?.authorization?.refreshToken).toBe('three');
    jar.remove(`${NAMES.refresh}.0`);
    expect((await store.get())?.authorization?.refreshToken).toBe('two');
    await store.delete();
    expect((await replay.get())?.authorization?.refreshToken).toBe('two');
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
    const session = createSession({ accessToken: 'r'.repeat(4000) });

    await createStore(jar).set(session);

    const pieces = jar
      .names()
      .filter((name) => name.startsWith(`${NAMES.authorization}.`));
    expect(pieces).toEqual([
      `${NAMES.authorization}.0`,
      `${NAMES.authorization}.1`,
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
      createSession({ accessToken: 'r'.repeat(4000) }),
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
      ]),
    );
  });

  it('clears the one cookie, and any pieces past the new count, when a part is split', async () => {
    const jar = new Jar();
    await createStore(jar).set(
      createSession({ accessToken: 'r'.repeat(4000) }),
    );
    jar.set(NAMES.authorization, 'stale');
    jar.set(`${NAMES.authorization}.2`, 'stale-extra-piece');

    await createStore(jar).set(
      createSession({ accessToken: 'r'.repeat(3000) }),
    );

    expect(jar.has(NAMES.authorization)).toBe(false);
    expect(jar.has(`${NAMES.authorization}.1`)).toBe(true);
    expect(jar.has(`${NAMES.authorization}.2`)).toBe(false);
    await expect(createStore(jar).get()).resolves.toMatchObject({
      authorization: { accessToken: 'r'.repeat(3000) },
    });
  });

  it('reads only the pieces written together when a later write had fewer', async () => {
    const jar = new Jar();
    await createStore(jar).set(
      createSession({ accessToken: 'r'.repeat(4000) }),
    );
    const other = new Jar();
    const shorter = createSession({ accessToken: 's'.repeat(3000) });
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
      createSession({ accessToken: 'r'.repeat(4000) }),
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
      createSession({ accessToken: 'r'.repeat(4000) }),
    );

    await createStore(jar).delete();

    expect(jar.names()).toEqual([]);
    await expect(createStore(jar).get()).resolves.toBeUndefined();
  });

  it('deletes the pieces past one the browser dropped', async () => {
    const jar = new Jar();
    await createStore(jar).set(
      createSession({ accessToken: 'r'.repeat(4000) }),
    );
    expect(jar.has(`${NAMES.authorization}.1`)).toBe(true);
    jar.remove(`${NAMES.authorization}.0`);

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
    const replacement = createSession({ accessToken: 'r'.repeat(4000) });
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
      authorization: { accessToken: 'r'.repeat(4000) },
    });
  });

  it('expires unseen numbered cookies when a cross-site form_post replacement shrinks from chunks to a whole cookie or fewer chunks', async () => {
    // Login 1 wrote a 2-chunk Authorization (`.0`, `.1`) plus an unseen legacy `.2` into the browser jar.
    const browserJar = new Jar();
    await createStore(browserJar).set(
      createSession({ accessToken: 'a'.repeat(4000) }),
    );
    browserJar.set(`${NAMES.authorization}.2`, 'stale-piece-2');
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

    // Case 2: Fewer-chunks transition (3 pieces `.0..2` -> 2 chunks `.0..1`) during cross-site `form_post`.
    await createStore(browserJar).set(
      createSession({ accessToken: 'b'.repeat(4000) }),
    );
    browserJar.set(`${NAMES.authorization}.2`, 'stale-piece-2');
    expect(browserJar.has(`${NAMES.authorization}.2`)).toBe(true);

    const fewerChunksCallback = new Jar();
    await createStore(fewerChunksCallback).set(
      createSession({ accessToken: 'c'.repeat(3000) }),
    );
    for (const write of fewerChunksCallback.writes) {
      browserJar.set(write.name, write.value, write.options);
    }

    expect(browserJar.has(`${NAMES.authorization}.0`)).toBe(true);
    expect(browserJar.has(`${NAMES.authorization}.1`)).toBe(true);
    expect(browserJar.has(`${NAMES.authorization}.2`)).toBe(false);
    await expect(createStore(browserJar).get()).resolves.toMatchObject({
      authorization: { accessToken: 'c'.repeat(3000) },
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
    // Two large legacy/remaining pending login transaction cookies (~7,600 bytes).
    jar.set('__Host-Mondo.Verification.0', 't'.repeat(3800));
    jar.set('__Host-Mondo.Verification.1', 't'.repeat(3800));
    jar.writes.length = 0;

    const store = createStore(jar);
    const largeSession = createSession({
      // Session alone fits under 7 KiB (~6.9 KiB), but combined with the two
      // remaining transaction cookies exceeds the 14 KiB auth Cookie header budget.
      accessToken: 'r'.repeat(4000),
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
          `__Host-Mondo.Verification.0=${'t'.repeat(3800)}`,
          `__Host-Mondo.Verification.1=${'t'.repeat(3800)}`,
        ].join('; '),
      },
    });
    const response = new Response();
    const cookies = new HttpCookieStore(request, response);

    // Simulate callback consuming the first transaction cookie before writing the session.
    cookies.set('__Host-Mondo.Verification.0', '', { maxAge: 0 });

    const store = new NewStatelessSessionStore(config, () => cookies);
    const largeSession = createSession({
      accessToken: 'r'.repeat(4000),
    });

    await expect(store.set(largeSession)).resolves.toBeUndefined();
    expect(response.headers.getSetCookie().length).toBeGreaterThan(1);
  });

  it('refuses cross-session overlay backup recovery when an unrelated session supplies its own overlay cookies', async () => {
    const config = createTestConfig();

    // Victim logs in and rotates tokens twice so worker memory holds Victim's latest backup.
    const victimJar = new Jar();
    const victimStore = new NewStatelessSessionStore(config, () => victimJar);
    const victimBase = createSession({
      accessToken: 'victim-at-0',
      refreshToken: 'victim-rt-0',
    });
    victimBase.user = { tnt: 'tenant', sub: 'victim' };
    await victimStore.set(victimBase);
    const staleVictimBaseJar = victimJar.clone();

    const v1 = await victimStore.get();
    if (!v1?.authorization) throw new Error('Expected victim session.');
    v1.authorization = {
      ...v1.authorization,
      accessToken: 'victim-at-1',
      refreshToken: 'victim-rt-1',
    };
    await victimStore.updateAuthorization(v1);

    // Attacker logs in separately (NOT a predecessor of Victim) and rotates twice to get Refresh.0 & Refresh.1.
    const attackerJar = new Jar();
    const attackerStore = new NewStatelessSessionStore(
      config,
      () => attackerJar,
    );
    const attackerSession = createSession({
      accessToken: 'attacker-at-0',
      refreshToken: 'attacker-rt-0',
    });
    attackerSession.user = { tnt: 'tenant', sub: 'attacker' };
    await attackerStore.set(attackerSession);
    for (let i = 1; i <= 2; i++) {
      const a = await attackerStore.get();
      if (!a?.authorization) throw new Error('Expected attacker session.');
      a.authorization = {
        ...a.authorization,
        accessToken: `attacker-at-${i}`,
        refreshToken: `attacker-rt-${i}`,
      };
      await attackerStore.updateAuthorization(a);
    }

    // Attacker pairs Victim's stale base cookies with Attacker's own valid Refresh.0 and Refresh.1.
    const forgedJar = staleVictimBaseJar.clone();
    for (const slot of ['0', '1']) {
      const val = attackerJar.get(`${NAMES.refresh}.${slot}`)?.value;
      if (val) forgedJar.set(`${NAMES.refresh}.${slot}`, val);
    }

    const resolved = await new NewStatelessSessionStore(
      config,
      () => forgedJar,
    ).get();
    // Must NOT recover Victim's newest rotated credentials from worker memory!
    expect(resolved?.authorization?.accessToken).toBe('victim-at-0');
    expect(resolved?.authorization?.refreshToken).toBe('victim-rt-0');
  });

  it('ignores malformed overlay cookies (including bad mac prefix and Object.prototype passwordId) without breaking a valid session', async () => {
    const jar = new Jar();
    const store = createStore(jar);
    await store.set(createSession({ refreshToken: 'r-ok' }));

    jar.set(`${NAMES.refresh}.0`, 'BAD*1*2*3*4*5*6*7~2');
    jar.set(`${NAMES.refresh}.1`, 'Fe26.2*toString*a*b*c**d*e~2');
    jar.set(`${NAMES.touch}.0`, 'Fe26.2*1*2*3*4*abc*6*7~2');

    await expect(store.get()).resolves.toMatchObject({
      authorization: { refreshToken: 'r-ok' },
    });
  });

  it('clears fixed overlay cookies on delete even when CookieStore omits optional getAll()', async () => {
    const backing = new Jar();
    const minimalStore: CookieStore = {
      get: (name) => backing.get(name),
      set: (...args: unknown[]) =>
        (backing.set as (...params: unknown[]) => void)(...args),
    };
    const config = createTestConfig();
    const store = new NewStatelessSessionStore(config, () => minimalStore);
    const session = createSession({ refreshToken: 'r1' });
    await store.set(session);
    await store.touch();
    const loaded = await store.get();
    if (!loaded?.authorization) throw new Error('Expected session.');
    loaded.authorization = { ...loaded.authorization, refreshToken: 'r2' };
    await store.updateAuthorization(loaded);

    expect(backing.has(`${NAMES.touch}.0`)).toBe(true);
    expect(backing.has(`${NAMES.refresh}.0`)).toBe(true);

    await store.delete();
    expect(backing.names()).toEqual([]);
  });

  it('blocks post-logout overlay writes so in-flight refresh or touch cannot emit Set-Cookie or resurrect backups', async () => {
    const config = createTestConfig();
    const jar = new Jar();
    const store = new NewStatelessSessionStore(config, () => jar);
    await store.set(createSession({ refreshToken: 'r1' }));
    const inFlightJar = jar.clone();
    const inFlightSession = await new NewStatelessSessionStore(
      config,
      () => inFlightJar,
    ).get();
    if (!inFlightSession?.authorization) throw new Error('Expected session.');

    // Logout deletes session and records overlay tombstones.
    await store.delete();

    // Delayed refresh write from the logged-out session must throw and emit zero Set-Cookie writes.
    inFlightJar.writes.length = 0;
    inFlightSession.authorization = {
      ...inFlightSession.authorization,
      refreshToken: 'r2-post-logout',
    };
    await expect(
      new NewStatelessSessionStore(
        config,
        () => inFlightJar,
      ).updateAuthorization(inFlightSession),
    ).rejects.toThrow(/logged out/i);
    expect(inFlightJar.writes).toEqual([]);

    // Delayed touch write from the logged-out session is silently skipped with zero writes.
    await new NewStatelessSessionStore(config, () => inFlightJar).touch();
    expect(inFlightJar.writes).toEqual([]);
  });

  it('blocks updateAuthorization fallback resurrection after logout deletes the Authorization cookie', async () => {
    const config = createTestConfig();
    const jar = new Jar();
    const store = new NewStatelessSessionStore(config, () => jar);
    await store.set(createSession({ refreshToken: 'rt-1' }));

    const inFlightSession = await store.get();
    if (!inFlightSession?.authorization) throw new Error('Expected session.');

    // Logout deletes all cookies (including Authorization) and sets overlay tombstones.
    await store.delete();
    expect(jar.has(NAMES.authorization)).toBe(false);

    jar.writes.length = 0;
    inFlightSession.authorization = {
      ...inFlightSession.authorization,
      refreshToken: 'rt-2',
    };
    await expect(store.updateAuthorization(inFlightSession)).rejects.toThrow(
      /logged out/i,
    );
    expect(jar.writes).toEqual([]);
    expect(jar.has(NAMES.session)).toBe(false);
    expect(jar.has(NAMES.authorization)).toBe(false);
  });

  it('recovers replacement login Touch and Refresh overlays across distinct workers without shared in-memory predecessors', async () => {
    vi.useFakeTimers();
    try {
      const workerAConfig = createTestConfig();
      const workerBConfig = createTestConfig();
      const jar = new Jar();
      const storeA = new NewStatelessSessionStore(workerAConfig, () => jar);

      // Login 1 on Worker A.
      const login1 = createSession({ refreshToken: 'rt-login1' });
      await storeA.set(login1);
      const login1Jar = jar.clone();
      const login1Session = await new NewStatelessSessionStore(
        workerAConfig,
        () => login1Jar,
      ).get();
      if (!login1Session?.authorization) throw new Error('Expected login1.');

      // Query-mode replacement Login 2 on Worker A (writes sessionEnv.prev = loginTag(login1.sid)).
      const login2 = createSession({ refreshToken: 'rt-login2' });
      await storeA.set(login2);

      // Worker B (separate Config instance, zero shared predecessors map!) reads Login 2,
      // updates its Refresh and Touch overlays so Worker B backs them up.
      const storeB = new NewStatelessSessionStore(workerBConfig, () => jar);
      const s2 = await storeB.get();
      if (!s2?.authorization) throw new Error('Expected login2.');
      const initialUpdatedAt = s2.updatedAt;
      s2.authorization = {
        ...s2.authorization,
        accessToken: 'fresh-s2-token',
        refreshToken: 'rt-login2-r1',
      };
      // Advance clock before both updates so Touch writes a strictly newer updatedAt
      // and both Refresh and Touch backups remain within the 30s grace window.
      vi.advanceTimersByTime(120_000);
      await storeB.updateAuthorization(s2);
      await storeB.touch();
      const touched = await storeB.get();
      expect(touched?.updatedAt).toBe(initialUpdatedAt + 120);

      // Delayed Login 1 Refresh and Touch overlays arrive and overwrite Login 2's slots!
      const s2RefreshSlot = jar.has(`${NAMES.refresh}.0`) ? 0 : 1;
      const s2TouchSlot = jar.has(`${NAMES.touch}.0`) ? 0 : 1;
      // Force Login 1's overlay writes into the EXACT slots occupied by Login 2.
      overlayState(login1Session).slot = s2TouchSlot;
      overlayState(login1Session).refreshSlot = s2RefreshSlot;
      overlayState(login1Session).revision = 0;
      login1Session.authorization = {
        ...login1Session.authorization,
        accessToken: 'stale-login1-token',
        refreshToken: 'rt-login1-late',
      };
      const delayedJar = login1Jar.clone();
      const delayedStore = new NewStatelessSessionStore(
        workerAConfig,
        () => delayedJar,
      );
      await delayedStore.updateAuthorization(login1Session);
      await delayedStore.touch();
      // Apply delayed Login 1's overlay writes onto the browser jar.
      for (const write of delayedJar.writes) {
        if (
          write.name.startsWith(`${NAMES.refresh}.`) ||
          write.name.startsWith(`${NAMES.touch}.`)
        ) {
          jar.set(write.name, write.value, write.options);
        }
      }

      // Worker B must recover BOTH Login 2's Refresh AND Login 2's Touch overlays via sessionEnv.prev!
      const recovered = await storeB.get();
      expect(recovered?.sid).toBe(s2.sid);
      expect(recovered?.authorization?.accessToken).toBe('fresh-s2-token');
      expect(recovered?.authorization?.refreshToken).toBe('rt-login2-r1');
      expect(recovered?.updatedAt).toBe(initialUpdatedAt + 120);
    } finally {
      vi.useRealTimers();
    }
  });

  it('clears legacy 22-character overlay cookies on delete even when CookieStore omits getAll', async () => {
    const config = createTestConfig();
    const backing = new Jar();
    const noGetAllStore: CookieStore = {
      get: (name) => backing.get(name),
      set: (...args: unknown[]) =>
        backing.set(...(args as Parameters<Jar['set']>)),
    };
    const store = new NewStatelessSessionStore(config, () => noGetAllStore);
    const session = createSession();
    await store.set(session);
    const sid = session.sid as string;

    const legacyTouch = `${NAMES.touch}.${computeOverlayBinding(config, 'Touch', sid).slice(0, 22)}`;
    const legacyRefresh = `${NAMES.refresh}.${computeOverlayBinding(config, 'Refresh', sid).slice(0, 22)}`;
    backing.set(legacyTouch, 'legacy-touch-seal');
    backing.set(legacyRefresh, 'legacy-refresh-seal');

    await store.delete();
    expect(backing.has(legacyTouch)).toBe(false);
    expect(backing.has(legacyRefresh)).toBe(false);
  });

  it('rotates sid and clears stale backups when set() is called on an already-persisted session', async () => {
    const config = createTestConfig();
    const jar = new Jar();
    const store = new NewStatelessSessionStore(config, () => jar);

    // Initial login and two refreshes -> backups holds revision 2 under sid-1.
    const session = createSession({
      accessToken: 'tok-0',
      refreshToken: 'rt-0',
    });
    await store.set(session);
    const originalSid = session.sid;

    const s1 = await store.get();
    if (!s1?.authorization) throw new Error('Expected session.');
    s1.authorization = {
      ...s1.authorization,
      accessToken: 'tok-rev1',
      refreshToken: 'rt-1',
    };
    await store.updateAuthorization(s1);

    const s2 = await store.get();
    if (!s2?.authorization) throw new Error('Expected session.');
    s2.authorization = {
      ...s2.authorization,
      accessToken: 'tok-rev2-stale',
      refreshToken: 'rt-2-stale',
    };
    await store.updateAuthorization(s2);

    // Direct store.set() reusing the existing Session object (with originalSid) must rotate sid
    // so a subsequent revision-1 update cannot resurrect tok-rev2-stale from backups.
    s2.authorization = {
      ...s2.authorization,
      accessToken: 'tok-rewritten-base',
      refreshToken: 'rt-rewritten-base',
    };
    await store.set(s2);
    expect(s2.sid).toBeTruthy();
    expect(s2.sid).not.toBe(originalSid);

    const afterSet = await store.get();
    if (!afterSet?.authorization)
      throw new Error('Expected rewritten session.');
    afterSet.authorization = {
      ...afterSet.authorization,
      accessToken: 'tok-new-rev1',
      refreshToken: 'rt-new-rev1',
    };
    await store.updateAuthorization(afterSet);

    const finalSession = await store.get();
    expect(finalSession?.sid).toBe(s2.sid);
    expect(finalSession?.authorization?.accessToken).toBe('tok-new-rev1');
    expect(finalSession?.authorization?.refreshToken).toBe('rt-new-rev1');
  });

  it('admits 2 KB access + 2 KB ID token base sessions and caches 1.5–2 KB refreshed JWT access tokens in Refresh overlays', async () => {
    const config = createTestConfig();
    const jar = new Jar();
    const store = new NewStatelessSessionStore(config, () => jar);

    // Base login with 2,000-byte access token, 2,000-byte ID token, and rich claims (~7.7 KiB <= 12 KiB).
    const now = epoch();
    const initial = new Session({
      user: {
        tnt: 'tenant-123',
        sub: 'auth0|user_1234567890',
        email: 'alice@example.com',
        name: 'Alice Example',
        picture: 'https://cdn.example.com/avatars/alice.png',
        roles: ['admin', 'billing', 'member'],
      },
      issuedAt: now,
      updatedAt: now,
      expiresAt: now + 3600,
      authorization: {
        accessToken: 'a'.repeat(2000),
        expiresAt: now + 600,
        refreshToken: 'rt-initial',
      },
      authentication: { idToken: 'i'.repeat(2000) },
    });

    await store.set(initial);
    const loaded = await store.get();
    expect(loaded?.authorization?.accessToken).toBe('a'.repeat(2000));
    expect(loaded?.authentication?.idToken).toBe('i'.repeat(2000));
    if (!loaded?.authorization) throw new Error('Expected loaded session.');

    // Refresh returning a 1,500-byte JWT access token must be cached in full (not dropped to empty accessToken).
    loaded.authorization = {
      ...loaded.authorization,
      accessToken: 'j'.repeat(1500),
      refreshToken: 'rt-rotated-1',
    };
    await store.updateAuthorization(loaded);

    const afterFirstRefresh = await store.get();
    expect(afterFirstRefresh?.authorization?.accessToken).toBe(
      'j'.repeat(1500),
    );
    expect(afterFirstRefresh?.authorization?.refreshToken).toBe('rt-rotated-1');
    expect(cookiePairsHeaderBytes(jar.getAll())).toBeLessThanOrEqual(
      AUTH_COOKIE_HEADER_LIMIT_BYTES,
    );

    // Second refresh returning a 2,000-byte JWT access token also fits within 14 KiB and is cached in full.
    if (!afterFirstRefresh?.authorization) {
      throw new Error('Expected session after first refresh.');
    }
    afterFirstRefresh.authorization = {
      ...afterFirstRefresh.authorization,
      accessToken: 'k'.repeat(2000),
      refreshToken: 'rt-rotated-2',
    };
    await store.updateAuthorization(afterFirstRefresh);

    const afterSecondRefresh = await store.get();
    expect(afterSecondRefresh?.authorization?.accessToken).toBe(
      'k'.repeat(2000),
    );
    expect(afterSecondRefresh?.authorization?.refreshToken).toBe(
      'rt-rotated-2',
    );
    expect(cookiePairsHeaderBytes(jar.getAll())).toBeLessThanOrEqual(
      AUTH_COOKIE_HEADER_LIMIT_BYTES,
    );
  });
});

describe('overlay headroom', () => {
  function largeSession(accessTokenBytes = 4000) {
    const session = createSession({
      accessToken: 'a'.repeat(accessTokenBytes),
    });
    session.authentication = { idToken: 'i'.repeat(3600) };
    return session;
  }

  it('keeps room for the first touch after caching a full refresh grant', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const jar = new Jar();
    const store = createStore(jar);
    // About 10.8 KB of base cookies leaves room for a 2.2 KB refreshed access
    // token, but not for that token plus a later Touch overlay.
    await store.set(largeSession(3200));
    const baseBytes = cookiePairsHeaderBytes(jar.getAll());
    expect(baseBytes).toBeGreaterThan(10_500);
    expect(baseBytes).toBeLessThanOrEqual(SESSION_COOKIE_HEADER_LIMIT_BYTES);
    expect(jar.names().some((name) => name.startsWith(NAMES.touch))).toBe(
      false,
    );

    const loaded = await store.get();
    if (!loaded?.authorization) throw new Error('Expected a session');
    loaded.authorization = {
      ...loaded.authorization,
      accessToken: 'j'.repeat(2200),
      refreshToken: 'rt-rotated',
    };
    await store.updateAuthorization(loaded);

    for (let i = 0; i < 3; i++) {
      await expect(store.touch()).resolves.toBeDefined();
    }
    expect(warn).not.toHaveBeenCalled();
    expect(jar.names().some((name) => name.startsWith(NAMES.touch))).toBe(true);
    expect(cookiePairsHeaderBytes(jar.getAll())).toBeLessThanOrEqual(
      AUTH_COOKIE_HEADER_LIMIT_BYTES,
    );
    expect((await store.get())?.authorization?.refreshToken).toBe('rt-rotated');
    warn.mockRestore();
  });

  it('keeps room for touches and refresh rotations alongside pending logins', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const config = createTestConfig();
    const jar = new Jar();
    const store = new NewStatelessSessionStore(config, () => jar);
    await store.set(largeSession());

    const transactions = transactionStoreFactory(config, jar);
    for (const state of ['a', 'b', 'c']) {
      await transactions.save({
        state: state.repeat(43),
        nonce: 'n'.repeat(43),
        code_verifier: 'v'.repeat(43),
        return_to: `https://app.example.com/reports?filters=${'f'.repeat(300)}`,
      });
    }
    expect(await transactions.hasActiveTransactions()).toBe(true);

    await expect(store.touch()).resolves.toBeDefined();
    const loaded = await store.get();
    if (!loaded?.authorization) throw new Error('Expected a session');
    loaded.authorization = {
      ...loaded.authorization,
      refreshToken: 'r'.repeat(400),
    };
    await store.updateAuthorization(loaded);

    expect(warn).not.toHaveBeenCalled();
    expect(jar.names().some((name) => name.startsWith(NAMES.touch))).toBe(true);
    expect((await store.get())?.authorization?.refreshToken).toBe(
      'r'.repeat(400),
    );
    expect(cookiePairsHeaderBytes(jar.getAll())).toBeLessThanOrEqual(
      AUTH_COOKIE_HEADER_LIMIT_BYTES,
    );
    warn.mockRestore();
  });

  it('still starts a login when reserving overlay room would leave none', async () => {
    const config = createTestConfig();
    const jar = new Jar();
    await new NewStatelessSessionStore(config, () => jar).set(largeSession());
    const transactions = transactionStoreFactory(config, jar);

    await transactions.save({
      state: 's'.repeat(43),
      nonce: 'n'.repeat(43),
      code_verifier: 'v'.repeat(43),
      return_to: 'https://app.example.com/dashboard',
    });

    expect(await transactions.hasActiveTransactions()).toBe(true);
    expect(cookiePairsHeaderBytes(jar.getAll())).toBeLessThanOrEqual(
      AUTH_COOKIE_HEADER_LIMIT_BYTES,
    );
  });

  it('returns the current session when a touch cannot be written', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const jar = new Jar();
    const store = createStore(jar);
    const session = createSession();
    session.updatedAt -= 60;
    await store.set(session);
    const before = await store.get();
    if (!before) throw new Error('Expected a session');

    vi.spyOn(jar, 'set').mockImplementation(() => {
      throw new Error('Cookie header too large');
    });
    const touched = await store.touch();

    expect(touched?.user.sub).toBe('user_123');
    expect(touched?.updatedAt).toBe(before.updatedAt);
    expect(touched?.expiresAt).toBe(before.expiresAt);
    expect(warn).toHaveBeenCalledOnce();
    warn.mockRestore();
  });

  it('keeps room for the alternating Refresh slot and a fresh login after caching a refresh grant', async () => {
    const config = createTestConfig();
    const jar = new Jar();
    const store = new NewStatelessSessionStore(config, () => jar);
    // ~10.8 KiB base session leaves room for one full refresh grant right up
    // to 14 KiB unless Refresh reserves room for its alternating slot and a
    // minimal login transaction.
    await store.set(largeSession(3200));
    await store.touch();

    const first = await store.get();
    if (!first?.authorization) throw new Error('Expected a session');
    first.authorization = {
      ...first.authorization,
      accessToken: 'j'.repeat(1800),
      refreshToken: `rt-1-${'r'.repeat(60)}`,
    };
    await store.updateAuthorization(first);

    // Refresh #2 writes to the opposite alternating slot while Refresh.0 stays
    // in the jar, and must still fit even with a 512-char rotated refresh token.
    const second = await store.get();
    if (!second?.authorization) throw new Error('Expected a session');
    const longRefreshToken = `rt-2-${'r'.repeat(507)}`;
    second.authorization = {
      ...second.authorization,
      accessToken: 'k'.repeat(1800),
      refreshToken: longRefreshToken,
    };
    await store.updateAuthorization(second);
    expect((await store.get())?.authorization?.refreshToken).toBe(
      longRefreshToken,
    );

    // Refresh #3 overwrites Refresh.0 and also succeeds cleanly.
    const third = await store.get();
    if (!third?.authorization) throw new Error('Expected a session');
    third.authorization = {
      ...third.authorization,
      accessToken: 'm'.repeat(1800),
      refreshToken: 'rt-3',
    };
    await store.updateAuthorization(third);
    expect((await store.get())?.authorization?.refreshToken).toBe('rt-3');

    // Starting a new login must remain possible while the session is signed in.
    const transactions = transactionStoreFactory(config, jar);
    await transactions.save({
      state: 's'.repeat(43),
      nonce: 'n'.repeat(43),
      code_verifier: 'v'.repeat(43),
      return_to: 'https://app.example.com/dashboard',
    });
    expect(await transactions.hasActiveTransactions()).toBe(true);
    expect(cookiePairsHeaderBytes(jar.getAll())).toBeLessThanOrEqual(
      AUTH_COOKIE_HEADER_LIMIT_BYTES,
    );
  });

  it('tops up an undersized opposite Refresh slot reserve so a later rotation still fits', async () => {
    const config = createTestConfig();
    const jar = new Jar();
    const store = new NewStatelessSessionStore(config, () => jar);
    await store.set(largeSession(2600));
    await store.touch();

    // First refresh writes a small rotation-only Refresh.0 (~490 B).
    const first = await store.get();
    if (!first?.authorization) throw new Error('Expected a session');
    first.authorization = {
      ...first.authorization,
      accessToken: 'x'.repeat(3000),
      refreshToken: 'rt-short-1',
    };
    await store.updateAuthorization(first);

    // Second refresh writes Refresh.1 and must keep at least the rotation
    // reserve for Refresh.0 so Refresh #3 can store a 512-char rotated token.
    const second = await store.get();
    if (!second?.authorization) throw new Error('Expected a session');
    second.authorization = {
      ...second.authorization,
      accessToken: 'y'.repeat(1600),
      refreshToken: 'rt-short-2',
    };
    await store.updateAuthorization(second);

    const third = await store.get();
    if (!third?.authorization) throw new Error('Expected a session');
    const longRefreshToken = `rt-3-${'r'.repeat(507)}`;
    third.authorization = {
      ...third.authorization,
      accessToken: 'z'.repeat(1600),
      refreshToken: longRefreshToken,
    };
    await store.updateAuthorization(third);
    expect((await store.get())?.authorization?.refreshToken).toBe(
      longRefreshToken,
    );
    expect(cookiePairsHeaderBytes(jar.getAll())).toBeLessThanOrEqual(
      AUTH_COOKIE_HEADER_LIMIT_BYTES,
    );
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

  clone(): Jar {
    const copy = new Jar();
    for (const [name, value] of this.cookies.entries()) {
      copy.cookies.set(name, value);
    }
    return copy;
  }
}

function createStore(jar: Jar, secret?: string | string[]) {
  return new NewStatelessSessionStore(
    createTestConfig(secret ? { secret } : {}),
    () => jar,
  );
}

function createSession(
  authorization: { accessToken?: string; refreshToken?: string } = {},
) {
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
