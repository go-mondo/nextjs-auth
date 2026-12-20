import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createTestConfig } from '../test-utils';
import {
  invalidateRefreshToken,
  MAX_KEYS_PER_LINEAGE,
  queueRefreshGrant,
  REFRESH_TOKEN_ROTATION_GRACE_SECONDS,
  RefreshGrantInvalidatedError,
} from './refresh-grant-queue';

describe('queueRefreshGrant', () => {
  let config: ReturnType<typeof createTestConfig>;

  beforeEach(() => {
    vi.useFakeTimers();
    config = createTestConfig();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('runs concurrent grants one at a time with the latest refresh token', async () => {
    const grant = vi
      .fn()
      .mockResolvedValueOnce({ refresh_token: 'r2' })
      .mockResolvedValueOnce({ refresh_token: 'r3' });

    const results = await Promise.all([
      queueRefreshGrant(config, 'r1', grant),
      queueRefreshGrant(config, 'r1', grant),
    ]);

    expect(grant.mock.calls.map(([token]) => token)).toEqual(['r1', 'r2']);
    expect(results.map((result) => result.refreshToken)).toEqual(['r2', 'r3']);
  });

  it('keeps the refresh token when the server does not rotate it', async () => {
    const grant = vi.fn().mockResolvedValue({});

    await expect(queueRefreshGrant(config, 'r1', grant)).resolves.toEqual({
      tokens: {},
      refreshToken: 'r1',
    });
  });

  it('reuses a rotated refresh token for a stale cookie during the grace window', async () => {
    const grant = vi
      .fn()
      .mockResolvedValueOnce({ refresh_token: 'r2' })
      .mockResolvedValueOnce({});

    await queueRefreshGrant(config, 'r1', grant);
    await queueRefreshGrant(config, 'r1', grant);

    expect(grant.mock.calls.map(([token]) => token)).toEqual(['r1', 'r2']);
  });

  it('shares the queue between old and rotated refresh tokens', async () => {
    const grant = vi
      .fn()
      .mockResolvedValueOnce({ refresh_token: 'r2' })
      .mockResolvedValueOnce({ refresh_token: 'r3' })
      .mockResolvedValueOnce({});

    await queueRefreshGrant(config, 'r1', grant);
    await Promise.all([
      queueRefreshGrant(config, 'r1', grant),
      queueRefreshGrant(config, 'r2', grant),
    ]);

    expect(grant.mock.calls.map(([token]) => token)).toEqual([
      'r1',
      'r2',
      'r3',
    ]);
  });

  it('forgets rotated refresh tokens after the grace window', async () => {
    const grant = vi
      .fn()
      .mockResolvedValueOnce({ refresh_token: 'r2' })
      .mockResolvedValueOnce({});

    await queueRefreshGrant(config, 'r1', grant);
    await vi.advanceTimersByTimeAsync(
      REFRESH_TOKEN_ROTATION_GRACE_SECONDS * 1000,
    );
    await queueRefreshGrant(config, 'r1', grant);

    expect(grant.mock.calls.map(([token]) => token)).toEqual(['r1', 'r1']);
  });

  it('bounds old refresh-token retention per lineage', async () => {
    let token = 'r0';
    for (let i = 1; i <= MAX_KEYS_PER_LINEAGE + 2; i++) {
      const next = `r${i}`;
      await queueRefreshGrant(config, token, async () => ({
        refresh_token: next,
      }));
      token = next;
    }

    // Oldest key r0 was evicted from the lineage, so calling with r0 starts fresh instead of reusing latest.
    const seen: string[] = [];
    await queueRefreshGrant(config, 'r0', async (used) => {
      seen.push(used);
      return {};
    });
    expect(seen).toEqual(['r0']);
  });

  it('coordinates logout with an in-flight refresh, rejecting delayed responses and returning the latest rotated token', async () => {
    let markStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      markStarted = resolve;
    });
    let resolveGrant!: (value: { refresh_token: string }) => void;
    const inFlight = queueRefreshGrant(
      config,
      'r1',
      () =>
        new Promise<{ refresh_token: string }>((resolve) => {
          resolveGrant = resolve;
          markStarted();
        }),
    );

    await started;
    const logoutPromise = invalidateRefreshToken(config, 'r1');
    resolveGrant({ refresh_token: 'r2-rotated' });

    await expect(inFlight).rejects.toBeInstanceOf(RefreshGrantInvalidatedError);
    await expect(logoutPromise).resolves.toBe('r2-rotated');
  });

  it('continues with the previous refresh token after a failed grant', async () => {
    const grant = vi
      .fn()
      .mockRejectedValueOnce(new Error('boom'))
      .mockResolvedValueOnce({});

    const results = await Promise.allSettled([
      queueRefreshGrant(config, 'r1', grant),
      queueRefreshGrant(config, 'r1', grant),
    ]);

    expect(results.map((result) => result.status)).toEqual([
      'rejected',
      'fulfilled',
    ]);
    expect(grant.mock.calls.map(([token]) => token)).toEqual(['r1', 'r1']);
  });

  it('keeps queues separate per worker instance', async () => {
    const workerA = createTestConfig();
    const workerB = createTestConfig();
    const grant = vi
      .fn()
      .mockResolvedValueOnce({ refresh_token: 'r2' })
      .mockResolvedValueOnce({});

    await queueRefreshGrant(workerA, 'r1', grant);
    await queueRefreshGrant(workerB, 'r1', grant);

    expect(grant.mock.calls.map(([token]) => token)).toEqual(['r1', 'r1']);
  });
});
