import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createTestConfig } from '../test-utils';
import {
  invalidateRefreshToken,
  MAX_KEYS_PER_LINEAGE,
  MAX_LINEAGES,
  queueAndCommitRefreshGrant,
  queueRefreshGrant,
  REFRESH_TOKEN_ROTATION_GRACE_SECONDS,
  RefreshGrantInvalidatedError,
  RefreshGrantQueueCapacityError,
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
    expect(results.map((result) => result.revision)).toEqual([1, 2]);
    await vi.advanceTimersByTimeAsync(
      REFRESH_TOKEN_ROTATION_GRACE_SECONDS * 1000,
    );
    const next = await queueRefreshGrant(
      config,
      'r3',
      async () => ({ refresh_token: 'r4' }),
      2,
    );
    expect(next.revision).toBe(3);
  });

  it('orders persistence with grants and continues with the rotated token after a failed write', async () => {
    let started!: () => void;
    const writing = new Promise<void>((resolve) => {
      started = resolve;
    });
    let finish!: () => void;
    const pending = new Promise<void>((resolve) => {
      finish = resolve;
    });
    const first = queueAndCommitRefreshGrant(
      config,
      'r1',
      async () => ({ refresh_token: 'r2' }),
      0,
      async ({ revision }) => {
        expect(revision).toBe(1);
        started();
        await pending;
        throw new Error('write failed');
      },
    );
    const grant = vi.fn().mockResolvedValue({ refresh_token: 'r3' });
    const second = queueRefreshGrant(config, 'r1', grant);
    await writing;
    expect(grant).not.toHaveBeenCalled();
    finish();
    await expect(first).rejects.toThrow('write failed');
    await expect(second).resolves.toMatchObject({
      refreshToken: 'r3',
      revision: 1,
    });
    expect(grant).toHaveBeenCalledWith('r2');
  });

  it('retains a written rotation when the access token is subsequently rejected', async () => {
    await expect(
      queueAndCommitRefreshGrant(
        config,
        'r1',
        async () => ({ refresh_token: 'r2' }),
        0,
        async ({ markPersisted }) => {
          markPersisted();
          throw new Error('insufficient scope');
        },
      ),
    ).rejects.toThrow('insufficient scope');
    const next = await queueRefreshGrant(config, 'r1', async () => ({}));
    expect(next).toMatchObject({ refreshToken: 'r2', revision: 2 });
  });

  it('keeps the refresh token when the server does not rotate it', async () => {
    const grant = vi.fn().mockResolvedValue({});

    await expect(queueRefreshGrant(config, 'r1', grant)).resolves.toEqual({
      tokens: {},
      refreshToken: 'r1',
      revision: 1,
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

  it('coordinates logout with an in-flight refresh, rejecting racing and delayed requests during the grace window', async () => {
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

    // A racing request arriving while logout is still waiting on grant 1 MUST
    // be rejected immediately without invoking grant()!
    const racingGrant = vi.fn().mockResolvedValue({ refresh_token: 'r-rogue' });
    await expect(
      queueRefreshGrant(config, 'r1', racingGrant),
    ).rejects.toBeInstanceOf(RefreshGrantInvalidatedError);
    expect(racingGrant).not.toHaveBeenCalled();

    resolveGrant({ refresh_token: 'r2-rotated' });

    await expect(inFlight).rejects.toBeInstanceOf(RefreshGrantInvalidatedError);
    await expect(logoutPromise).resolves.toBe('r2-rotated');

    // Delayed requests carrying either the old or newly rotated token are also rejected
    // throughout the bounded grace period.
    await expect(
      queueRefreshGrant(config, 'r1', racingGrant),
    ).rejects.toBeInstanceOf(RefreshGrantInvalidatedError);
    await expect(
      queueRefreshGrant(config, 'r2-rotated', racingGrant),
    ).rejects.toBeInstanceOf(RefreshGrantInvalidatedError);
    expect(racingGrant).not.toHaveBeenCalled();

    // After the grace window elapses, the tombstoned keys are evicted cleanly.
    await vi.advanceTimersByTimeAsync(
      REFRESH_TOKEN_ROTATION_GRACE_SECONDS * 1000,
    );
    await expect(
      queueRefreshGrant(config, 'r2-rotated', async () => ({})),
    ).resolves.toEqual({ tokens: {}, refreshToken: 'r2-rotated', revision: 1 });
  });

  it('evicts settled lineages at capacity without evicting an in-flight grant, and applies backpressure when all slots are busy', async () => {
    let resolveHeld!: (value: { refresh_token: string }) => void;
    let markHeldStarted!: () => void;
    const heldStarted = new Promise<void>((resolve) => {
      markHeldStarted = resolve;
    });

    const first = queueRefreshGrant(
      config,
      'held-token',
      () =>
        new Promise<{ refresh_token: string }>((resolve) => {
          resolveHeld = resolve;
          markHeldStarted();
        }),
    );
    await heldStarted;

    // Fill the queue to MAX_LINEAGES with settled grants.
    for (let i = 0; i < MAX_LINEAGES; i++) {
      await queueRefreshGrant(config, `settled-${i}`, async () => ({
        refresh_token: `settled-${i}`,
      }));
    }

    // Queueing held-token again MUST still serialize behind the in-flight grant!
    const secondCallTokens: string[] = [];
    const second = queueRefreshGrant(config, 'held-token', async (used) => {
      secondCallTokens.push(used);
      return { refresh_token: 'held-token-3' };
    });

    // Second grant must NOT have started while the first is still open.
    await Promise.resolve();
    expect(secondCallTokens).toEqual([]);

    resolveHeld({ refresh_token: 'held-token-2' });
    await expect(first).resolves.toMatchObject({
      refreshToken: 'held-token-2',
    });
    await expect(second).resolves.toMatchObject({
      refreshToken: 'held-token-3',
    });
    expect(secondCallTokens).toEqual(['held-token-2']);

    // When EVERY slot (MAX_LINEAGES) is actively in flight, a new lineage is rejected with backpressure.
    const busyConfig = createTestConfig();
    const resolvers: Array<() => void> = [];
    const busyPromises: Array<Promise<unknown>> = [];
    for (let i = 0; i < MAX_LINEAGES; i++) {
      busyPromises.push(
        queueRefreshGrant(
          busyConfig,
          `busy-${i}`,
          () =>
            new Promise<{ refresh_token?: string }>((resolve) => {
              resolvers.push(() => resolve({}));
            }),
        ),
      );
    }

    await expect(
      queueRefreshGrant(busyConfig, 'overflow-token', async () => ({})),
    ).rejects.toBeInstanceOf(RefreshGrantQueueCapacityError);

    for (const resolve of resolvers) resolve();
    await Promise.all(busyPromises);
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
