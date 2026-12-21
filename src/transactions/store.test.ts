import { serialize } from 'cookie';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { type CookieStore, HttpCookieStore } from '../http/cookies';
import {
  AUTH_COOKIE_HEADER_LIMIT_BYTES,
  COOKIE_LIMIT_BYTES,
  cookiePairsHeaderBytes,
} from '../session/stores/sealed-cookies';
import { createTestConfig } from '../test-utils';
import {
  MAX_CONCURRENT_TRANSACTIONS,
  TransactionStore,
  transactionStoreFactory,
} from './store';

describe('TransactionStore', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-06-01T12:00:00.000Z'));
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('saves verification data with an explicit short TTL without clearing existing session cookies', async () => {
    const jar = new MemoryCookieStore();
    jar.set('__Host-Mondo.Session', 'existing-session-cookie');
    const config = createTestConfig({ transaction: { ttl: 300 } });
    const store = transactionStoreFactory(config, jar);

    await store.save({
      code_verifier: 'verifier',
      nonce: 'nonce',
      state: 'state-1',
      max_age: 0,
      return_to: '/dashboard',
      response_mode: 'query',
    });

    // Existing session cookie must remain untouched until replacement login succeeds.
    expect(jar.get('__Host-Mondo.Session')?.value).toBe(
      'existing-session-cookie',
    );
    const write = jar.writes.find((entry) =>
      entry.name.startsWith('__Host-Mondo.Verification.'),
    );
    expect(write?.options).toMatchObject({
      httpOnly: true,
      secure: true,
      path: '/',
      maxAge: 300,
    });

    const consumed = await store.consume('state-1');
    expect(consumed).toEqual({
      status: 'ok',
      transaction: expect.objectContaining({
        code_verifier: 'verifier',
        nonce: 'nonce',
        state: 'state-1',
        max_age: 0,
        return_to: '/dashboard',
        response_mode: 'query',
      }),
    });
    // Consuming the only transaction clears its verification cookie.
    expect(jar.getAll()).toEqual([
      { name: '__Host-Mondo.Session', value: 'existing-session-cookie' },
    ]);
  });

  it('expires abandoned login transactions once their short TTL elapses', async () => {
    const jar = new MemoryCookieStore();
    const config = createTestConfig({ transaction: { ttl: 120 } });
    const store = transactionStoreFactory(config, jar);

    await store.save({
      code_verifier: 'verifier',
      nonce: 'nonce',
      state: 'abandoned',
    });

    vi.advanceTimersByTime(121 * 1000);

    await expect(store.consume('abandoned')).resolves.toEqual({
      status: 'missing',
    });
    expect(jar.get('__Host-Mondo.Verification')).toBeUndefined();
  });

  it('supports bounded concurrent sign-ins and consumes only the matching state', async () => {
    const jar = new MemoryCookieStore();
    const config = createTestConfig();
    const store = transactionStoreFactory(config, jar);

    await store.save({
      code_verifier: 'verifier-1',
      nonce: 'nonce-1',
      state: 'state-1',
      return_to: '/tab-1',
    });
    await store.save({
      code_verifier: 'verifier-2',
      nonce: 'nonce-2',
      state: 'state-2',
      return_to: '/tab-2',
    });

    // Complete tab 2 first; tab 1 remains usable.
    await expect(store.consume('state-2')).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: 'state-2', return_to: '/tab-2' },
    });
    expect(jar.getAll()).toHaveLength(1);

    // Complete tab 1 next; all transaction cookies are now cleared.
    await expect(store.consume('state-1')).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: 'state-1', return_to: '/tab-1' },
    });
    expect(jar.getAll()).toEqual([]);
  });

  it('preserves both logins when two tabs start simultaneously from separate empty request snapshots', async () => {
    const config = createTestConfig();

    // Two concurrent requests both start from an empty browser cookie jar.
    const res1 = new Response();
    const res2 = new Response();
    const store1 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login'),
        res1,
      ),
    );
    const store2 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login'),
        res2,
      ),
    );

    await Promise.all([
      store1.save({
        code_verifier: 'verifier-tab-1',
        nonce: 'nonce-tab-1',
        state: 'state-tab-1',
        return_to: '/tab-1',
      }),
      store2.save({
        code_verifier: 'verifier-tab-2',
        nonce: 'nonce-tab-2',
        state: 'state-tab-2',
        return_to: '/tab-2',
      }),
    ]);

    // Apply BOTH responses' Set-Cookie headers into one browser cookie header.
    const browserCookies = new Map<string, string>();
    for (const response of [res1, res2]) {
      for (const field of response.headers.getSetCookie()) {
        const pair = field.split(';')[0] ?? '';
        const eq = pair.indexOf('=');
        const name = pair.slice(0, eq);
        const value = pair.slice(eq + 1);
        if (value) browserCookies.set(name, value);
        else browserCookies.delete(name);
      }
    }

    const cookieHeader = () =>
      [...browserCookies].map(([k, v]) => `${k}=${v}`).join('; ');

    // First tab's callback succeeds and removes only its own cookie.
    const cbRes1 = new Response();
    const cbStore1 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/callback', {
          headers: { cookie: cookieHeader() },
        }),
        cbRes1,
      ),
    );
    await expect(cbStore1.consume('state-tab-1')).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: 'state-tab-1', return_to: '/tab-1' },
    });

    // Apply cbRes1 Set-Cookie cleanup, then verify tab 2 STILL completes cleanly!
    for (const field of cbRes1.headers.getSetCookie()) {
      const pair = field.split(';')[0] ?? '';
      const eq = pair.indexOf('=');
      const name = pair.slice(0, eq);
      const value = pair.slice(eq + 1);
      if (!value) browserCookies.delete(name);
    }

    const cbStore2 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/callback', {
          headers: { cookie: cookieHeader() },
        }),
        new Response(),
      ),
    );
    await expect(cbStore2.consume('state-tab-2')).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: 'state-tab-2', return_to: '/tab-2' },
    });
  });

  it('evicts the oldest transaction when concurrent logins exceed the cap and preserves remaining sign-ins on stale callbacks', async () => {
    const jar = new MemoryCookieStore();
    const store = transactionStoreFactory(createTestConfig(), jar);

    for (let i = 1; i <= MAX_CONCURRENT_TRANSACTIONS + 1; i++) {
      await store.save({
        code_verifier: `v-${i}`,
        nonce: `n-${i}`,
        state: `state-${i}`,
      });
    }

    // Oldest was evicted -> stale callback returns mismatch WITHOUT deleting the 3 valid tabs.
    await expect(store.consume('state-1')).resolves.toEqual({
      status: 'mismatch',
    });

    // Remaining active logins still complete cleanly!
    await expect(store.consume('state-4')).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: 'state-4', code_verifier: 'v-4' },
    });
    await expect(store.consume('state-3')).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: 'state-3', code_verifier: 'v-3' },
    });
    await expect(store.consume('state-2')).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: 'state-2', code_verifier: 'v-2' },
    });
    expect(jar.get('__Host-Mondo.Verification')).toBeUndefined();
  });

  it('bounds the sealed transaction cookie by bytes, pruning oldest entries and rejecting an oversized single entry', async () => {
    const jar = new MemoryCookieStore();
    const store = transactionStoreFactory(createTestConfig(), jar);

    // Three pending logins with 750-char return_to values and realistic PKCE/state/nonce lengths
    for (let i = 1; i <= 3; i++) {
      await store.save({
        code_verifier: `verifier-${i}-${'v'.repeat(43)}`,
        nonce: `nonce-${i}-${'n'.repeat(43)}`,
        state: `state-${i}-${'s'.repeat(43)}`,
        return_to: `https://app.example.com/search?filter=${'x'.repeat(750)}&tab=${i}`,
      });

      const lastWrite = jar.writes.at(-1);
      if (!lastWrite) {
        throw new Error('Expected verification cookie write.');
      }
      const serialized = serialize(
        lastWrite.name,
        lastWrite.value,
        lastWrite.options,
      );
      expect(serialized.length).toBeLessThanOrEqual(COOKIE_LIMIT_BYTES);
    }

    // Newest login must be preserved and consumable.
    await expect(
      store.consume(`state-3-${'s'.repeat(43)}`),
    ).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: `state-3-${'s'.repeat(43)}` },
    });

    // A single transaction whose return_to makes even 1 entry exceed 4096 bytes fails cleanly.
    const singleJar = new MemoryCookieStore();
    const singleStore = transactionStoreFactory(createTestConfig(), singleJar);
    await expect(
      singleStore.save({
        code_verifier: 'v'.repeat(64),
        nonce: 'n'.repeat(64),
        state: 's'.repeat(64),
        return_to: `https://app.example.com/search?q=${'z'.repeat(3500)}`,
      }),
    ).rejects.toMatchObject({ status: 400 });
    expect(singleJar.writes).toEqual([]);
  });

  it('rejects transactions bound to a different issuer or client', async () => {
    const jar = new MemoryCookieStore();
    const storeA = transactionStoreFactory(
      createTestConfig({ clientId: 'client-a' }),
      jar,
    );
    const storeB = transactionStoreFactory(
      createTestConfig({ clientId: 'client-b' }),
      jar,
    );

    await storeA.save({
      code_verifier: 'verifier',
      nonce: 'nonce',
      state: 'state-a',
    });

    await expect(storeB.consume('state-a')).resolves.toEqual({
      status: 'missing',
    });
  });

  it('destroys malformed or corrupted verification cookies', async () => {
    const jar = new MemoryCookieStore();
    jar.set('transaction', 'not-a-valid-seal');
    const store = new TransactionStore(
      { 1: '01234567890123456789012345678901' },
      jar,
      'transaction',
      { path: '/', httpOnly: true },
    );

    await expect(store.read()).resolves.toBeUndefined();
    expect(jar.get('transaction')).toBeUndefined();
  });

  it('budgets existing session cookies and pending transactions together under AUTH_COOKIE_HEADER_LIMIT_BYTES', async () => {
    const config = createTestConfig();
    const jar = new MemoryCookieStore();

    // Populate a valid ~11,826-byte session across the three default session cookies.
    jar.set('__Host-Mondo.Session', 's'.repeat(3900), {});
    jar.set('__Host-Mondo.Authorization', 'a'.repeat(3900), {});
    jar.set('__Host-Mondo.Authentication', 'i'.repeat(3950), {});

    const store = transactionStoreFactory(config, jar);

    // Three sequential logins with 750-character return_to filters must prune
    // older transactions so the combined Cookie header stays within budget.
    for (let i = 1; i <= 3; i++) {
      await store.save({
        code_verifier: `verifier-${i}-${'v'.repeat(43)}`,
        nonce: `nonce-${i}-${'n'.repeat(43)}`,
        state: `state-${i}-${'s'.repeat(43)}`,
        return_to: `https://app.example.com/search?filter=${'x'.repeat(750)}&tab=${i}`,
      });

      const headerBytes = cookiePairsHeaderBytes(jar.getAll());
      expect(headerBytes).toBeLessThanOrEqual(AUTH_COOKIE_HEADER_LIMIT_BYTES);
    }

    // The newest login must succeed and existing session cookies must remain intact.
    await expect(
      store.consume(`state-3-${'s'.repeat(43)}`),
    ).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: `state-3-${'s'.repeat(43)}` },
    });
    expect(jar.get('__Host-Mondo.Session')?.value).toHaveLength(3900);

    // A single login that cannot fit alongside the existing session even after
    // pruning all other transactions is declined with 400 before redirecting.
    const writesBefore = jar.writes.length;
    await expect(
      store.save({
        code_verifier: 'v'.repeat(43),
        nonce: 'n'.repeat(43),
        state: 'oversized-combined-state',
        return_to: `https://app.example.com/search?filter=${'q'.repeat(1800)}`,
      }),
    ).rejects.toMatchObject({ status: 400 });
    expect(jar.writes.length).toBe(writesBefore);
  });

  it('limits transaction scanning and cleanup strictly to owned names (legacy base and 12-hex suffix)', async () => {
    const config = createTestConfig({
      transaction: { name: '__Host-Mondo' },
    });
    const jar = new MemoryCookieStore();

    // Default session cookies share the `__Host-Mondo.` prefix, plus an unrelated cookie.
    jar.set('__Host-Mondo.Session', 'session-value', {});
    jar.set('__Host-Mondo.Authorization', 'authz-value', {});
    jar.set('__Host-Mondo.Authentication', 'authn-value', {});
    jar.set('__Host-Mondo.custom', 'custom-value', {});
    // Stale legacy base cookie IS owned and should be cleaned up.
    jar.set('__Host-Mondo', 'corrupt-legacy-tx', {});

    const store = transactionStoreFactory(config, jar);

    await store.save({
      code_verifier: 'verifier-1',
      nonce: 'nonce-1',
      state: 'state-prefix-collision',
    });

    // Session cookies and unrelated cookies sharing the prefix must survive!
    expect(jar.get('__Host-Mondo.Session')?.value).toBe('session-value');
    expect(jar.get('__Host-Mondo.Authorization')?.value).toBe('authz-value');
    expect(jar.get('__Host-Mondo.Authentication')?.value).toBe('authn-value');
    expect(jar.get('__Host-Mondo.custom')?.value).toBe('custom-value');
    // Corrupt legacy base cookie was cleaned up.
    expect(jar.get('__Host-Mondo')).toBeUndefined();

    // Consuming and destroying must also leave non-transaction cookies untouched.
    await expect(
      store.consume('state-prefix-collision'),
    ).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: 'state-prefix-collision' },
    });
    store.destroy();

    expect(jar.get('__Host-Mondo.Session')?.value).toBe('session-value');
    expect(jar.get('__Host-Mondo.Authorization')?.value).toBe('authz-value');
    expect(jar.get('__Host-Mondo.Authentication')?.value).toBe('authn-value');
    expect(jar.get('__Host-Mondo.custom')?.value).toBe('custom-value');
  });

  it('bounds overlapping simultaneous login responses on a large existing session under AUTH_COOKIE_HEADER_LIMIT_BYTES', async () => {
    const config = createTestConfig();
    // Simulate a valid 11,826-byte existing session present on BOTH simultaneous requests.
    const initialCookies = new Map<string, string>([
      ['__Host-Mondo.Session', 's'.repeat(3900)],
      ['__Host-Mondo.Authorization', 'a'.repeat(3900)],
      ['__Host-Mondo.Authentication', 'i'.repeat(3950)],
    ]);
    const initialHeader = [...initialCookies]
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');

    const res1 = new Response();
    const res2 = new Response();
    const store1 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login', {
          headers: { cookie: initialHeader },
        }),
        res1,
      ),
    );
    const store2 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login', {
          headers: { cookie: initialHeader },
        }),
        res2,
      ),
    );

    // Two overlapping login starts with 1,200-char return_to filters from the
    // exact same cookie snapshot must collapse onto the single bounded cookie
    // rather than stacking above Node's 16,384-byte header limit.
    await Promise.all([
      store1.save({
        code_verifier: `verifier-1-${'v'.repeat(43)}`,
        nonce: `nonce-1-${'n'.repeat(43)}`,
        state: 'concurrent-large-state-1',
        return_to: `https://app.example.com/search?filter=${'x'.repeat(1200)}&tab=1`,
      }),
      store2.save({
        code_verifier: `verifier-2-${'v'.repeat(43)}`,
        nonce: `nonce-2-${'n'.repeat(43)}`,
        state: 'concurrent-large-state-2',
        return_to: `https://app.example.com/search?filter=${'y'.repeat(1200)}&tab=2`,
      }),
    ]);

    // Apply BOTH responses' Set-Cookie headers into one browser cookie jar.
    const browserCookies = new Map<string, string>(initialCookies);
    for (const response of [res1, res2]) {
      for (const field of response.headers.getSetCookie()) {
        const pair = field.split(';')[0] ?? '';
        const eq = pair.indexOf('=');
        const name = pair.slice(0, eq);
        const value = pair.slice(eq + 1);
        if (value) browserCookies.set(name, value);
        else browserCookies.delete(name);
      }
    }

    const combinedPairs = [...browserCookies.entries()].map(
      ([name, value]) => ({ name, value }),
    );
    expect(cookiePairsHeaderBytes(combinedPairs)).toBeLessThanOrEqual(
      AUTH_COOKIE_HEADER_LIMIT_BYTES,
    );

    const cookieHeader = [...browserCookies]
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');

    // Stale first tab callback returns mismatch WITHOUT deleting tab 2's cookie.
    const staleRes = new Response();
    const staleStore = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/callback', {
          headers: { cookie: cookieHeader },
        }),
        staleRes,
      ),
    );
    await expect(
      staleStore.consume('concurrent-large-state-1'),
    ).resolves.toEqual({ status: 'mismatch' });
    expect(staleRes.headers.getSetCookie()).toEqual([]);

    // Active second tab callback consumes the shared slot cleanly.
    const activeRes = new Response();
    const activeStore = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/callback', {
          headers: { cookie: cookieHeader },
        }),
        activeRes,
      ),
    );
    await expect(
      activeStore.consume('concurrent-large-state-2'),
    ).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: 'concurrent-large-state-2' },
    });
  });

  it('uses a consistent layout for mixed-size overlapping starts so combined Cookie headers stay within budget', async () => {
    const config = createTestConfig();

    // Case 1: 10,205-byte session snapshot with three mixed-size concurrent starts
    // (420, 420, and 2,380-character return_to filters). All three must pick the
    // same shared-slot layout so applying all responses stays <= 14 KB.
    const largeSessionCookies = new Map<string, string>([
      ['__Host-Mondo.Session', 's'.repeat(3370)],
      ['__Host-Mondo.Authorization', 'a'.repeat(3370)],
      ['__Host-Mondo.Authentication', 'i'.repeat(3390)],
    ]);
    const largeHeader = [...largeSessionCookies]
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
    expect(largeHeader.length).toBeGreaterThanOrEqual(10200);

    const mixedResponses = [new Response(), new Response(), new Response()];
    const mixedStores = mixedResponses.map((res) =>
      transactionStoreFactory(
        config,
        new HttpCookieStore(
          new Request('https://app.example.com/auth/login', {
            headers: { cookie: largeHeader },
          }),
          res,
        ),
      ),
    );

    const filterLengths = [420, 420, 2380];
    await Promise.all(
      mixedStores.map((store, index) =>
        store.save({
          code_verifier: `verifier-${index}-${'v'.repeat(43)}`,
          nonce: `nonce-${index}-${'n'.repeat(43)}`,
          state: `mixed-large-state-${index}`,
          return_to: `https://app.example.com/search?filter=${'f'.repeat(filterLengths[index] ?? 420)}&tab=${index}`,
        }),
      ),
    );

    const browserCookies = new Map<string, string>(largeSessionCookies);
    for (const response of mixedResponses) {
      for (const field of response.headers.getSetCookie()) {
        const pair = field.split(';')[0] ?? '';
        const eq = pair.indexOf('=');
        const name = pair.slice(0, eq);
        const value = pair.slice(eq + 1);
        if (value) browserCookies.set(name, value);
        else browserCookies.delete(name);
      }
    }

    const combinedBytes = cookiePairsHeaderBytes(
      [...browserCookies.entries()].map(([name, value]) => ({ name, value })),
    );
    expect(combinedBytes).toBeLessThanOrEqual(AUTH_COOKIE_HEADER_LIMIT_BYTES);

    // Case 2: Medium (8,000-byte) session uses multi-slot mode with a fixed per-slot
    // allowance: small overlapping logins both succeed as addressed cookies, while
    // an oversized login is declined with 400 rather than switching to a separate cookie.
    const mediumSessionCookies = new Map<string, string>([
      ['__Host-Mondo.Session', 's'.repeat(2600)],
      ['__Host-Mondo.Authorization', 'a'.repeat(2600)],
      ['__Host-Mondo.Authentication', 'i'.repeat(2725)],
    ]);
    const mediumHeader = [...mediumSessionCookies]
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');

    const medRes1 = new Response();
    const medRes2 = new Response();
    const medResBig = new Response();
    const medStore1 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login', {
          headers: { cookie: mediumHeader },
        }),
        medRes1,
      ),
    );
    const medStore2 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login', {
          headers: { cookie: mediumHeader },
        }),
        medRes2,
      ),
    );
    const medStoreBig = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login', {
          headers: { cookie: mediumHeader },
        }),
        medResBig,
      ),
    );

    await Promise.all([
      medStore1.save({
        code_verifier: `v1-${'v'.repeat(43)}`,
        nonce: `n1-${'n'.repeat(43)}`,
        state: 'mixed-med-state-1',
        return_to: `https://app.example.com/search?filter=${'a'.repeat(420)}`,
      }),
      medStore2.save({
        code_verifier: `v2-${'v'.repeat(43)}`,
        nonce: `n2-${'n'.repeat(43)}`,
        state: 'mixed-med-state-2',
        return_to: `https://app.example.com/search?filter=${'b'.repeat(420)}`,
      }),
    ]);

    await expect(
      medStoreBig.save({
        code_verifier: `v3-${'v'.repeat(43)}`,
        nonce: `n3-${'n'.repeat(43)}`,
        state: 'mixed-med-state-big',
        return_to: `https://app.example.com/search?filter=${'c'.repeat(2380)}`,
      }),
    ).rejects.toMatchObject({ status: 400 });
    expect(medResBig.headers.getSetCookie()).toEqual([]);

    const medJar = new Map<string, string>(mediumSessionCookies);
    for (const response of [medRes1, medRes2]) {
      for (const field of response.headers.getSetCookie()) {
        const pair = field.split(';')[0] ?? '';
        const eq = pair.indexOf('=');
        const name = pair.slice(0, eq);
        const value = pair.slice(eq + 1);
        if (value) medJar.set(name, value);
        else medJar.delete(name);
      }
    }
    expect(
      cookiePairsHeaderBytes(
        [...medJar.entries()].map(([name, value]) => ({ name, value })),
      ),
    ).toBeLessThanOrEqual(AUTH_COOKIE_HEADER_LIMIT_BYTES);

    const medCombinedHeader = [...medJar]
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
    const verify1 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/callback', {
          headers: { cookie: medCombinedHeader },
        }),
        new Response(),
      ),
    );
    const verify2 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/callback', {
          headers: { cookie: medCombinedHeader },
        }),
        new Response(),
      ),
    );
    await expect(verify1.consume('mixed-med-state-1')).resolves.toMatchObject({
      status: 'ok',
    });
    await expect(verify2.consume('mixed-med-state-2')).resolves.toMatchObject({
      status: 'ok',
    });
  });

  it('caps transaction count and Cookie header bytes when a second wave of overlapping starts hits a partially full jar', async () => {
    const config = createTestConfig();
    // 5,993-byte existing session across the three default session cookies.
    const browserCookies = new Map<string, string>([
      ['__Host-Mondo.Session', 's'.repeat(1970)],
      ['__Host-Mondo.Authorization', 'a'.repeat(1970)],
      ['__Host-Mondo.Authentication', 'i'.repeat(1978)],
    ]);
    const applySetCookies = (response: Response) => {
      for (const field of response.headers.getSetCookie()) {
        const pair = field.split(';')[0] ?? '';
        const eq = pair.indexOf('=');
        const name = pair.slice(0, eq);
        const value = pair.slice(eq + 1);
        if (value) browserCookies.set(name, value);
        else browserCookies.delete(name);
      }
    };
    const toHeader = () =>
      [...browserCookies].map(([k, v]) => `${k}=${v}`).join('; ');

    // Wave 1: Populate two pending logins (~2,660 bytes each with ~1,400-char return_to).
    for (let i = 1; i <= 2; i++) {
      const res = new Response();
      const store = transactionStoreFactory(
        config,
        new HttpCookieStore(
          new Request('https://app.example.com/auth/login', {
            headers: { cookie: toHeader() },
          }),
          res,
        ),
      );
      await store.save({
        code_verifier: `w1-v-${i}-${'v'.repeat(43)}`,
        nonce: `w1-n-${i}-${'n'.repeat(43)}`,
        state: `wave1-state-${i}`,
        return_to: `https://app.example.com/search?filter=${'a'.repeat(1400)}&w=1&t=${i}`,
      });
      applySetCookies(res);
    }

    // Wave 2: Start TWO more logins simultaneously from the exact same partially-full snapshot.
    const snapshotHeader = toHeader();
    const wave2Res1 = new Response();
    const wave2Res2 = new Response();
    const wave2Store1 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login', {
          headers: { cookie: snapshotHeader },
        }),
        wave2Res1,
      ),
    );
    const wave2Store2 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login', {
          headers: { cookie: snapshotHeader },
        }),
        wave2Res2,
      ),
    );

    await Promise.all([
      wave2Store1.save({
        code_verifier: `w2-v-1-${'v'.repeat(43)}`,
        nonce: `w2-n-1-${'n'.repeat(43)}`,
        state: 'wave2-state-1',
        return_to: `https://app.example.com/search?filter=${'b'.repeat(1400)}&w=2&t=1`,
      }),
      wave2Store2.save({
        code_verifier: `w2-v-2-${'v'.repeat(43)}`,
        nonce: `w2-n-2-${'n'.repeat(43)}`,
        state: 'wave2-state-2',
        return_to: `https://app.example.com/search?filter=${'c'.repeat(1400)}&w=2&t=2`,
      }),
    ]);

    applySetCookies(wave2Res1);
    applySetCookies(wave2Res2);

    // Must NEVER hold more than MAX_CONCURRENT_TRANSACTIONS (3) transaction cookies
    // and combined Cookie header must stay <= AUTH_COOKIE_HEADER_LIMIT_BYTES (14 KB).
    const txCookies = [...browserCookies.keys()].filter((name) =>
      name.startsWith('__Host-Mondo.Verification'),
    );
    expect(txCookies.length).toBeLessThanOrEqual(MAX_CONCURRENT_TRANSACTIONS);
    expect(
      cookiePairsHeaderBytes(
        [...browserCookies.entries()].map(([name, value]) => ({ name, value })),
      ),
    ).toBeLessThanOrEqual(AUTH_COOKIE_HEADER_LIMIT_BYTES);

    // Both Wave 1 logins and the surviving Wave 2 login still consume cleanly.
    const cbStore = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/callback', {
          headers: { cookie: toHeader() },
        }),
        new Response(),
      ),
    );
    await expect(cbStore.consume('wave1-state-1')).resolves.toMatchObject({
      status: 'ok',
    });
    await expect(cbStore.consume('wave1-state-2')).resolves.toMatchObject({
      status: 'ok',
    });
    await expect(cbStore.consume('wave2-state-2')).resolves.toMatchObject({
      status: 'ok',
    });
  });
});

class MemoryCookieStore implements CookieStore {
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
}
