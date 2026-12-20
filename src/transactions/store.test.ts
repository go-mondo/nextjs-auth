import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { CookieStore } from '../http/cookies';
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
    const write = jar.writes.find(
      (entry) => entry.name === '__Host-Mondo.Verification',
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
    // Consuming the only transaction clears the verification cookie.
    expect(jar.get('__Host-Mondo.Verification')).toBeUndefined();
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
    expect(jar.get('__Host-Mondo.Verification')).toBeDefined();

    // Complete tab 1 next; cookie is now destroyed.
    await expect(store.consume('state-1')).resolves.toMatchObject({
      status: 'ok',
      transaction: { state: 'state-1', return_to: '/tab-1' },
    });
    expect(jar.get('__Host-Mondo.Verification')).toBeUndefined();
  });

  it('evicts the oldest transaction when concurrent logins exceed the cap', async () => {
    const jar = new MemoryCookieStore();
    const store = transactionStoreFactory(createTestConfig(), jar);

    for (let i = 1; i <= MAX_CONCURRENT_TRANSACTIONS + 1; i++) {
      await store.save({
        code_verifier: `v-${i}`,
        nonce: `n-${i}`,
        state: `state-${i}`,
      });
    }

    // Oldest was evicted -> mismatch clears the cookie.
    await expect(store.consume('state-1')).resolves.toEqual({
      status: 'mismatch',
    });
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
