import { serialize } from 'cookie';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { type CookieStore, HttpCookieStore } from '../http/cookies';
import {
  AUTH_COOKIE_HEADER_LIMIT_BYTES,
  COOKIE_LIMIT_BYTES,
  cookiePairsHeaderBytes,
  SESSION_COOKIE_HEADER_LIMIT_BYTES,
} from '../session/stores/sealed-cookies';
import { NewStatelessSessionStore } from '../session/stores/stateless-store';
import { Session } from '../session/model';
import { epoch } from '../session/utils';
import { createTestConfig } from '../test-utils';
import {
  MAX_CONCURRENT_TRANSACTIONS,
  MAX_TRANSACTION_SLOT_BYTES,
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

    await store1.save({
      code_verifier: 'verifier-tab-1',
      nonce: 'nonce-tab-1',
      state: 'state-tab-1',
      return_to: '/tab-1',
    });

    // Interleave unrelated empty-jar login starts from other browsers before
    // tab 2 starts from the same empty snapshot; unrelated traffic must never
    // wrap a shared cursor and cause tab 2 to overwrite tab 1's slot.
    for (let unrelated = 1; unrelated <= 2; unrelated++) {
      const otherStore = transactionStoreFactory(
        config,
        new HttpCookieStore(
          new Request('https://app.example.com/auth/login'),
          new Response(),
        ),
      );
      await otherStore.save({
        code_verifier: `unrelated-v-${unrelated}`,
        nonce: `unrelated-n-${unrelated}`,
        state: `unrelated-state-${unrelated}`,
      });
    }

    await store2.save({
      code_verifier: 'verifier-tab-2',
      nonce: 'nonce-tab-2',
      state: 'state-tab-2',
      return_to: '/tab-2',
    });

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

  it('bounds cookie slots and preserves the surviving tab when two simultaneous empty-jar logins collide on the same sha256 slot', async () => {
    const config = createTestConfig();
    const res1 = new Response();
    const res3 = new Response();

    // `state-tab-1` and `state-tab-3` both map to the same slot under the 3-slot stateless partition.
    await transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login'),
        res1,
      ),
    ).save({
      code_verifier: 'verifier-tab-1',
      nonce: 'nonce-tab-1',
      state: 'state-tab-1',
      return_to: '/tab-1',
    });
    await transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login'),
        res3,
      ),
    ).save({
      code_verifier: 'verifier-tab-3',
      nonce: 'nonce-tab-3',
      state: 'state-tab-3',
      return_to: '/tab-3',
    });

    const browserCookies = new Map<string, string>();
    for (const response of [res1, res3]) {
      for (const field of response.headers.getSetCookie()) {
        const pair = field.split(';')[0] ?? '';
        const eq = pair.indexOf('=');
        const name = pair.slice(0, eq);
        const value = pair.slice(eq + 1);
        if (value) browserCookies.set(name, value);
        else browserCookies.delete(name);
      }
    }

    // Both wrote the same physical slot, so only 1 cookie is held and size stays <= MAX_TRANSACTION_SLOT_BYTES.
    expect(browserCookies.size).toBe(1);
    expect(
      cookiePairsHeaderBytes(
        [...browserCookies.entries()].map(([name, value]) => ({ name, value })),
      ),
    ).toBeLessThanOrEqual(MAX_TRANSACTION_SLOT_BYTES);

    const cookieHeader = [...browserCookies]
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');

    // Overwritten tab receives `mismatch` without deleting the surviving tab's transaction.
    const mismatchRes = new Response();
    await expect(
      transactionStoreFactory(
        config,
        new HttpCookieStore(
          new Request('https://app.example.com/auth/callback', {
            headers: { cookie: cookieHeader },
          }),
          mismatchRes,
        ),
      ).consume('state-tab-1'),
    ).resolves.toEqual({ status: 'mismatch' });
    expect(mismatchRes.headers.getSetCookie()).toEqual([]);

    // Surviving tab completes cleanly.
    await expect(
      transactionStoreFactory(
        config,
        new HttpCookieStore(
          new Request('https://app.example.com/auth/callback', {
            headers: { cookie: cookieHeader },
          }),
          new Response(),
        ),
      ).consume('state-tab-3'),
    ).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: 'state-tab-3', return_to: '/tab-3' },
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

  it('bounds the sealed transaction cookie by bytes, keeping all slots within budget and rejecting oversized entries', async () => {
    const jar = new MemoryCookieStore();
    const store = transactionStoreFactory(createTestConfig(), jar);

    // Three pending logins with 240-char return_to values and realistic PKCE/state/nonce lengths
    for (let i = 1; i <= 3; i++) {
      await store.save({
        code_verifier: `verifier-${i}-${'v'.repeat(43)}`,
        nonce: `nonce-${i}-${'n'.repeat(43)}`,
        state: `state-${i}-${'s'.repeat(43)}`,
        return_to: `https://app.example.com/search?filter=${'x'.repeat(240)}&tab=${i}`,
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

    // A long return_to with query params degrades gracefully to pathname-only instead of failing login with 400.
    const singleJar = new MemoryCookieStore();
    const singleStore = transactionStoreFactory(createTestConfig(), singleJar);
    await singleStore.save({
      code_verifier: 'v'.repeat(64),
      nonce: 'n'.repeat(64),
      state: 'long-return-to-state',
      return_to: `https://app.example.com/search?q=${'z'.repeat(1850)}`,
    });
    await expect(
      singleStore.consume('long-return-to-state'),
    ).resolves.toMatchObject({
      status: 'ok',
      transaction: { return_to: 'https://app.example.com/search' },
    });

    // A transaction that cannot fit even without return_to still fails cleanly with 400.
    const hugeJar = new MemoryCookieStore();
    const hugeStore = transactionStoreFactory(createTestConfig(), hugeJar);
    await expect(
      hugeStore.save({
        code_verifier: 'v'.repeat(1850),
        nonce: 'n'.repeat(64),
        state: 's'.repeat(64),
      }),
    ).rejects.toMatchObject({ status: 400 });
    expect(hugeJar.writes).toEqual([]);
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

    // Populate a valid ~10,200-byte session across the three default session cookies.
    jar.set('__Host-Mondo.Session', 's'.repeat(3370), {});
    jar.set('__Host-Mondo.Authorization', 'a'.repeat(3370), {});
    jar.set('__Host-Mondo.Authentication', 'i'.repeat(3385), {});

    const store = transactionStoreFactory(config, jar);

    // Three sequential logins with 240-character return_to filters stay within
    // the combined 14 KiB budget alongside a full-sized existing session.
    for (let i = 1; i <= 3; i++) {
      await store.save({
        code_verifier: `verifier-${i}-${'v'.repeat(43)}`,
        nonce: `nonce-${i}-${'n'.repeat(43)}`,
        state: `state-${i}-${'s'.repeat(43)}`,
        return_to: `https://app.example.com/search?filter=${'x'.repeat(240)}&tab=${i}`,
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
    expect(jar.get('__Host-Mondo.Session')?.value).toHaveLength(3370);

    // An oversized return_to query degrades gracefully to path-only while keeping Cookie header <= 14 KiB.
    await store.save({
      code_verifier: 'v'.repeat(43),
      nonce: 'n'.repeat(43),
      state: 'oversized-combined-state',
      return_to: `https://app.example.com/search?filter=${'q'.repeat(1800)}`,
    });
    expect(cookiePairsHeaderBytes(jar.getAll())).toBeLessThanOrEqual(
      AUTH_COOKIE_HEADER_LIMIT_BYTES,
    );
    await expect(
      store.consume('oversized-combined-state'),
    ).resolves.toMatchObject({
      status: 'ok',
      transaction: { return_to: 'https://app.example.com/search' },
    });

    // A non-return_to payload exceeding the slot budget still fails cleanly with 400 without writing.
    const writesBefore = jar.writes.length;
    await expect(
      store.save({
        code_verifier: 'v'.repeat(1800),
        nonce: 'n'.repeat(43),
        state: 'oversized-verifier-state',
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

  it('bounds overlapping simultaneous login responses on a large existing session and declines oversized return_to values', async () => {
    const config = createTestConfig();
    // Simulate a valid ~10,200-byte existing session present on BOTH simultaneous requests.
    const initialCookies = new Map<string, string>([
      ['__Host-Mondo.Session', 's'.repeat(3370)],
      ['__Host-Mondo.Authorization', 'a'.repeat(3370)],
      ['__Host-Mondo.Authentication', 'i'.repeat(3385)],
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

    // An oversized non-return_to payload is declined with 400 before redirecting.
    await expect(
      store1.save({
        code_verifier: `verifier-big-${'v'.repeat(1200)}`,
        nonce: `nonce-big-${'n'.repeat(43)}`,
        state: 'concurrent-oversized-state',
      }),
    ).rejects.toMatchObject({ status: 400 });
    expect(res1.headers.getSetCookie()).toEqual([]);

    // Two overlapping login starts within the per-slot budget stay <= 14 KiB combined.
    await Promise.all([
      store1.save({
        code_verifier: `verifier-1-${'v'.repeat(43)}`,
        nonce: `nonce-1-${'n'.repeat(43)}`,
        state: 'state-tab-1',
        return_to: `https://app.example.com/search?filter=${'x'.repeat(240)}&tab=1`,
      }),
      store2.save({
        code_verifier: `verifier-2-${'v'.repeat(43)}`,
        nonce: `nonce-2-${'n'.repeat(43)}`,
        state: 'state-tab-2',
        return_to: `https://app.example.com/search?filter=${'y'.repeat(240)}&tab=2`,
      }),
    ]);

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
  });

  it('uses a consistent per-slot allowance for mixed-size overlapping starts so combined Cookie headers stay within budget', async () => {
    const config = createTestConfig();
    const sessionCookies = new Map<string, string>([
      ['__Host-Mondo.Session', 's'.repeat(3370)],
      ['__Host-Mondo.Authorization', 'a'.repeat(3370)],
      ['__Host-Mondo.Authentication', 'i'.repeat(3385)],
    ]);
    const header = [...sessionCookies].map(([k, v]) => `${k}=${v}`).join('; ');

    const res1 = new Response();
    const res2 = new Response();
    const resBig = new Response();
    const store1 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login', {
          headers: { cookie: header },
        }),
        res1,
      ),
    );
    const store2 = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login', {
          headers: { cookie: header },
        }),
        res2,
      ),
    );
    const storeBig = transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login', {
          headers: { cookie: header },
        }),
        resBig,
      ),
    );

    await Promise.all([
      store1.save({
        code_verifier: `v1-${'v'.repeat(43)}`,
        nonce: `n1-${'n'.repeat(43)}`,
        state: 'state-tab-1',
        return_to: `https://app.example.com/search?filter=${'a'.repeat(240)}`,
      }),
      store2.save({
        code_verifier: `v2-${'v'.repeat(43)}`,
        nonce: `n2-${'n'.repeat(43)}`,
        state: 'state-tab-2',
        return_to: `https://app.example.com/search?filter=${'b'.repeat(240)}`,
      }),
    ]);

    await expect(
      storeBig.save({
        code_verifier: `v3-${'v'.repeat(1200)}`,
        nonce: `n3-${'n'.repeat(43)}`,
        state: 'mixed-oversized-state',
      }),
    ).rejects.toMatchObject({ status: 400 });
    expect(resBig.headers.getSetCookie()).toEqual([]);

    const jar = new Map<string, string>(sessionCookies);
    for (const response of [res1, res2]) {
      for (const field of response.headers.getSetCookie()) {
        const pair = field.split(';')[0] ?? '';
        const eq = pair.indexOf('=');
        const name = pair.slice(0, eq);
        const value = pair.slice(eq + 1);
        if (value) jar.set(name, value);
        else jar.delete(name);
      }
    }
    expect(
      cookiePairsHeaderBytes(
        [...jar.entries()].map(([name, value]) => ({ name, value })),
      ),
    ).toBeLessThanOrEqual(AUTH_COOKIE_HEADER_LIMIT_BYTES);
  });

  it('caps transaction count and Cookie header bytes when a second wave of overlapping starts hits a partially full jar', async () => {
    const config = createTestConfig();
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

    // Wave 1: Populate two pending logins (~1,080 bytes each with 240-char return_to).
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
        return_to: `https://app.example.com/search?filter=${'a'.repeat(240)}&w=1&t=${i}`,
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
        return_to: `https://app.example.com/search?filter=${'b'.repeat(240)}&w=2&t=1`,
      }),
      wave2Store2.save({
        code_verifier: `w2-v-2-${'v'.repeat(43)}`,
        nonce: `w2-n-2-${'n'.repeat(43)}`,
        state: 'wave2-state-2',
        return_to: `https://app.example.com/search?filter=${'c'.repeat(240)}&w=2&t=2`,
      }),
    ]);

    applySetCookies(wave2Res1);
    applySetCookies(wave2Res2);

    const txCookies = [...browserCookies.keys()].filter((name) =>
      name.startsWith('__Host-Mondo.Verification'),
    );
    expect(txCookies.length).toBeLessThanOrEqual(MAX_CONCURRENT_TRANSACTIONS);
    expect(
      cookiePairsHeaderBytes(
        [...browserCookies.entries()].map(([name, value]) => ({ name, value })),
      ),
    ).toBeLessThanOrEqual(AUTH_COOKIE_HEADER_LIMIT_BYTES);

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

  it('keeps the combined Cookie header within AUTH_COOKIE_HEADER_LIMIT_BYTES when a callback writing a session overlaps concurrent login starts in either merge order', async () => {
    const config = createTestConfig();
    const initialCookies = new Map<string, string>();
    const applyResponse = (jar: Map<string, string>, response: Response) => {
      for (const field of response.headers.getSetCookie()) {
        const pair = field.split(';')[0] ?? '';
        const eq = pair.indexOf('=');
        const name = pair.slice(0, eq);
        const value = pair.slice(eq + 1);
        if (value) jar.set(name, value);
        else jar.delete(name);
      }
    };

    // Start with pending login A and NO session yet.
    const startARes = new Response();
    await transactionStoreFactory(
      config,
      new HttpCookieStore(
        new Request('https://app.example.com/auth/login'),
        startARes,
      ),
    ).save({
      code_verifier: `a-v-${'v'.repeat(43)}`,
      nonce: `a-n-${'n'.repeat(43)}`,
      state: 'login-a-state',
      return_to: '/dashboard',
    });
    applyResponse(initialCookies, startARes);
    const snapshotHeader = [...initialCookies]
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');

    // From that snapshot, callback A consumes A and writes a max-valid base session (~6.9 KiB),
    // while overlapping logins B and C write max-valid transaction cookies (~1.08 KiB each).
    const callbackRes = new Response();
    const callbackCookieStore = new HttpCookieStore(
      new Request('https://app.example.com/auth/callback', {
        headers: { cookie: snapshotHeader },
      }),
      callbackRes,
    );
    const consumed = await transactionStoreFactory(
      config,
      callbackCookieStore,
    ).consume('login-a-state');
    expect(consumed.status).toBe('ok');

    const now = epoch();
    const maxValidSession = new Session({
      user: { tnt: 'tenant', sub: 'user_123' },
      issuedAt: now,
      updatedAt: now,
      expiresAt: now + 3600,
      authorization: {
        accessToken: 'a'.repeat(4000),
        expiresAt: now + 600,
        refreshToken: 'refresh-token',
      },
      authentication: { idToken: 'id-token' },
    });
    await new NewStatelessSessionStore(config, () => callbackCookieStore).set(
      maxValidSession,
    );

    // An oversized base session (> 12 KiB) is rejected before writing.
    const oversizedSessionRes = new Response();
    const oversizedSessionStore = new HttpCookieStore(
      new Request('https://app.example.com/auth/callback', {
        headers: { cookie: snapshotHeader },
      }),
      oversizedSessionRes,
    );
    await expect(
      new NewStatelessSessionStore(config, () => oversizedSessionStore).set(
        new Session({
          user: { tnt: 'tenant', sub: 'user_123' },
          issuedAt: now,
          updatedAt: now,
          expiresAt: now + 3600,
          authorization: {
            accessToken: 'a'.repeat(5500),
            expiresAt: now + 600,
            refreshToken: 'r'.repeat(200),
          },
          authentication: { idToken: 'i'.repeat(5500) },
        }),
      ),
    ).rejects.toThrow(
      new RegExp(`more than ${SESSION_COOKIE_HEADER_LIMIT_BYTES}`),
    );
    expect(oversizedSessionRes.headers.getSetCookie()).toEqual([]);

    const loginBRes = new Response();
    const loginCRes = new Response();
    await Promise.all([
      transactionStoreFactory(
        config,
        new HttpCookieStore(
          new Request('https://app.example.com/auth/login', {
            headers: { cookie: snapshotHeader },
          }),
          loginBRes,
        ),
      ).save({
        code_verifier: `b-v-${'v'.repeat(43)}`,
        nonce: `b-n-${'n'.repeat(43)}`,
        state: 'state-tab-1',
        return_to: `https://app.example.com/search?filter=${'b'.repeat(240)}`,
      }),
      transactionStoreFactory(
        config,
        new HttpCookieStore(
          new Request('https://app.example.com/auth/login', {
            headers: { cookie: snapshotHeader },
          }),
          loginCRes,
        ),
      ).save({
        code_verifier: `c-v-${'v'.repeat(43)}`,
        nonce: `c-n-${'n'.repeat(43)}`,
        state: 'state-tab-2',
        return_to: `https://app.example.com/search?filter=${'c'.repeat(240)}`,
      }),
    ]);

    // Merge the three responses in BOTH orders: [callback, B, C] and [B, C, callback].
    for (const responses of [
      [callbackRes, loginBRes, loginCRes],
      [loginBRes, loginCRes, callbackRes],
    ]) {
      const merged = new Map<string, string>(initialCookies);
      for (const response of responses) {
        applyResponse(merged, response);
      }
      const totalBytes = cookiePairsHeaderBytes(
        [...merged.entries()].map(([name, value]) => ({ name, value })),
      );
      expect(totalBytes).toBeLessThanOrEqual(AUTH_COOKIE_HEADER_LIMIT_BYTES);
    }
  });

  it('clears all duplicate slots sharing the same state on consume()', async () => {
    const config = createTestConfig();
    const jar = new MemoryCookieStore();
    const store = transactionStoreFactory(config, jar);

    await store.save({
      code_verifier: 'verifier-dup',
      nonce: 'nonce-dup',
      state: 'dup-state',
    });

    const saved = jar.getAll()[0];
    if (!saved) throw new Error('Expected saved transaction cookie.');
    const otherSlot = saved.name.endsWith('.0')
      ? `${config.transaction.name}.1`
      : `${config.transaction.name}.0`;
    // Duplicate the sealed transaction cookie into a second slot.
    jar.set(otherSlot, saved.value, {});

    await expect(store.consume('dup-state')).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: 'dup-state' },
    });

    // Both slots must be cleared so a second consume() cannot replay the state.
    expect(jar.get(saved.name)).toBeUndefined();
    expect(jar.get(otherSlot)).toBeUndefined();
    await expect(store.consume('dup-state')).resolves.toEqual({
      status: 'missing',
    });
  });

  it('preserves 350-char return_to deep links verbatim and degrades huge path-only return_to cleanly to undefined', async () => {
    const config = createTestConfig();
    const jar = new MemoryCookieStore();
    const store = transactionStoreFactory(config, jar);

    const deepLink = `https://app.example.com/reports?tab=overview&utm_source=email&filter=${'a'.repeat(280)}`;
    expect(deepLink.length).toBeGreaterThan(340);

    await store.save({
      code_verifier: 'v'.repeat(43),
      nonce: 'n'.repeat(43),
      state: 'deep-link-state',
      return_to: deepLink,
    });
    await expect(store.consume('deep-link-state')).resolves.toMatchObject({
      status: 'ok',
      transaction: { return_to: deepLink },
    });

    // Huge path-only return_to without query params degrades cleanly to omitting return_to (redirects to /).
    await store.save({
      code_verifier: 'v'.repeat(43),
      nonce: 'n'.repeat(43),
      state: 'huge-path-state',
      return_to: `https://app.example.com/${'p'.repeat(2000)}`,
    });
    const consumed = await store.consume('huge-path-state');
    expect(consumed.status).toBe('ok');
    if (consumed.status === 'ok') {
      expect(consumed.transaction.return_to).toBeUndefined();
    }
  });

  it('seals return_to fallback candidates lazily so normal logins perform a single seal', async () => {
    const config = createTestConfig();
    const jar = new MemoryCookieStore();
    const store = transactionStoreFactory(config, jar);
    const encryptSpy = vi.spyOn(globalThis.crypto.subtle, 'encrypt');
    try {
      await store.save({
        code_verifier: 'v'.repeat(43),
        nonce: 'n'.repeat(43),
        state: 'single-seal-state',
        return_to: 'https://app.example.com/reports?tab=overview&page=2',
      });
      // Even though return_to has 3 candidates ([full, pathOnly, undefined]),
      // only the first candidate should be sealed when it already fits.
      expect(encryptSpy).toHaveBeenCalledTimes(1);
    } finally {
      encryptSpy.mockRestore();
    }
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
