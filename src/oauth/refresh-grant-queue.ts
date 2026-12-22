import type { Config } from '../config/types';

/**
 * Seconds a rotated or invalidated refresh token is remembered after its grants
 * settle, so a delayed request still carrying a previous token is coordinated
 * or rejected cleanly.
 */
export const REFRESH_TOKEN_ROTATION_GRACE_SECONDS = 15;

/**
 * Maximum number of historical refresh-token keys retained per lineage.
 * Oldest keys are evicted once exceeded so memory and old-token retention stay bounded.
 */
export const MAX_KEYS_PER_LINEAGE = 5;

/**
 * Maximum number of distinct refresh-token lineages retained per auth client
 * instance. Settled lineages are evicted first when this bound is reached; if
 * every slot is actively in flight, new work is rejected with backpressure
 * rather than breaking rotation serialization.
 */
export const MAX_LINEAGES = 1_000;

/**
 * Error thrown when a queued or in-flight refresh grant is cancelled because
 * the session was logged out.
 */
export class RefreshGrantInvalidatedError extends Error {
  constructor() {
    super('The session was logged out while refreshing the access token.');
    this.name = 'RefreshGrantInvalidatedError';
  }
}

/**
 * Error thrown when all refresh-grant queue slots are occupied by in-flight
 * grants and cannot safely evict an active lineage.
 */
export class RefreshGrantQueueCapacityError extends Error {
  constructor() {
    super(
      'Too many concurrent refresh grants are in flight; please retry shortly.',
    );
    this.name = 'RefreshGrantQueueCapacityError';
  }
}

/**
 * Refresh tokens issued from one another, sharing the latest one.
 */
type RefreshTokenLineage = {
  /** Resolves to the newest refresh token once queued grants settle. */
  latest: Promise<string>;

  /** Most recent settled refresh token, updated immediately on rotation. */
  currentToken: string;

  /** Monotonic write order, seeded by the revision in the request cookies. */
  revision: number;

  /** Bounded FIFO list of refresh tokens in this lineage pointing here. */
  keys: string[];

  /** Number of queued or currently executing grants on this lineage. */
  inFlight: number;

  /** Active cleanup timer for this lineage, if scheduled. */
  timer?: ReturnType<typeof setTimeout>;

  /** Whether logout invalidated this lineage. */
  invalidated: boolean;
};

type RefreshGrantQueue = Map<string, RefreshTokenLineage>;

export type PendingRefreshGrant<Tokens> = {
  tokens: Tokens;
  refreshToken: string;
  /** Proposed revision. Only a successful write advances the cookie slot. */
  revision: number;
  markPersisted: () => void;
};

const queues = new WeakMap<Config, RefreshGrantQueue>();

/**
 * Runs refresh grants for one refresh token one at a time.
 *
 * When the server rotates refresh tokens, two concurrent grants with the same
 * token would make the second fail with `invalid_grant`. Queued grants instead
 * use the refresh token the previous grant returned. Old-token retention is
 * strictly bounded by time, key count, and lineage count. Active in-flight
 * lineages are never evicted at capacity, and logout keeps invalidated tokens
 * discoverable through in-flight settlement and a bounded grace window so
 * racing requests carrying the same cookie are rejected.
 *
 * Note: This coordinates requests within one worker process. Across multiple
 * workers, an identity provider with strict single-use refresh tokens may
 * reject concurrent rotations with `invalid_grant`, which surfaces cleanly as
 * `ERR_INVALID_REFRESH_TOKEN`.
 *
 * @param config - Auth client instance that owns the queue.
 * @param refreshToken - Refresh token stored in the caller's session.
 * @param grant - Performs the refresh grant with the token to use.
 * @param storedRevision - Latest grant revision in the caller's sealed session.
 * @returns The grant's tokens, refresh token and revision to persist.
 */
export async function queueRefreshGrant<
  Tokens extends { refresh_token?: string },
>(
  config: Config,
  refreshToken: string,
  grant: (refreshToken: string) => Promise<Tokens>,
  storedRevision = 0,
): Promise<{ tokens: Tokens; refreshToken: string; revision: number }> {
  return queueAndCommitRefreshGrant(
    config,
    refreshToken,
    grant,
    storedRevision,
    async ({ tokens, refreshToken, revision, markPersisted }) => {
      markPersisted();
      return { tokens, refreshToken, revision };
    },
  );
}

/**
 * Keep session persistence in grant order. A later resource grant needs the
 * previous default authorization even if both requests arrived with the same
 * cookies. Advance the lineage before commit so a failed write cannot cause
 * the next caller to reuse a spent refresh token.
 */
export async function queueAndCommitRefreshGrant<
  Tokens extends { refresh_token?: string },
  Result,
>(
  config: Config,
  refreshToken: string,
  grant: (refreshToken: string) => Promise<Tokens>,
  storedRevision: number,
  commit: (result: PendingRefreshGrant<Tokens>) => Promise<Result>,
): Promise<Result> {
  const queue = getQueue(config);
  let lineage = queue.get(refreshToken);

  if (!lineage) {
    evictSettledLineagesOrReject(queue);
    lineage = {
      latest: Promise.resolve(refreshToken),
      currentToken: refreshToken,
      revision: storedRevision,
      keys: [refreshToken],
      inFlight: 0,
      invalidated: false,
    };
    queue.set(refreshToken, lineage);
  } else if (lineage.invalidated) {
    throw new RefreshGrantInvalidatedError();
  }

  if (lineage.timer) {
    clearTimeout(lineage.timer);
    lineage.timer = undefined;
  }

  const activeLineage = lineage;
  const previous = activeLineage.latest;
  activeLineage.inFlight += 1;

  const result = previous.then(async (current) => {
    try {
      if (activeLineage.invalidated) {
        throw new RefreshGrantInvalidatedError();
      }

      const tokens = await grant(current);
      const next = tokens.refresh_token ?? current;

      if (activeLineage.invalidated) {
        // Capture and index the newest rotated token so awaiting logout revokes
        // it and any delayed caller presenting it is also rejected.
        activeLineage.currentToken = next;
        addLineageKey(queue, activeLineage, next);
        throw new RefreshGrantInvalidatedError();
      }

      activeLineage.currentToken = next;
      addLineageKey(queue, activeLineage, next);

      // Cookie slots alternate by revision. A grant with no write must not
      // move the next update back onto the preceding response's slot.
      activeLineage.revision = Math.max(activeLineage.revision, storedRevision);
      const revision = activeLineage.revision + 1;
      const committed = await commit({
        tokens,
        refreshToken: next,
        revision,
        markPersisted: () => {
          activeLineage.revision = revision;
        },
      });
      if (activeLineage.invalidated) throw new RefreshGrantInvalidatedError();
      return committed;
    } finally {
      activeLineage.inFlight = Math.max(0, activeLineage.inFlight - 1);
    }
  });

  const latest = result.then(
    () => activeLineage.currentToken,
    () => activeLineage.currentToken,
  );
  activeLineage.latest = latest;

  void latest.then(() => {
    if (activeLineage.latest !== latest || activeLineage.inFlight > 0) {
      return;
    }

    scheduleLineageCleanup(queue, activeLineage, latest);
  });

  return result;
}

/**
 * Invalidates any queued or retained refresh-token lineage for `refreshToken`
 * during logout, keeping the invalidated token keys discoverable throughout
 * in-flight settlement and a bounded grace period so concurrent or delayed
 * requests carrying the same cookie are rejected.
 *
 * Returns the latest rotated token (waiting for an in-flight grant if one is
 * running) so logout revokes the newest token at the identity provider.
 */
export async function invalidateRefreshToken(
  config: Config,
  refreshToken: string,
): Promise<string> {
  const queue = getQueue(config);
  const lineage = queue.get(refreshToken);

  if (!lineage) {
    // Record a bounded invalidated tombstone if capacity allows so a delayed
    // request carrying the just-logged-out cookie is rejected during the grace window.
    if (evictSettledLineagesIfAvailable(queue)) {
      const tombstone: RefreshTokenLineage = {
        latest: Promise.resolve(refreshToken),
        currentToken: refreshToken,
        revision: 0,
        keys: [refreshToken],
        inFlight: 0,
        invalidated: true,
      };
      queue.set(refreshToken, tombstone);
      scheduleLineageCleanup(queue, tombstone, tombstone.latest);
    }
    return refreshToken;
  }

  lineage.invalidated = true;
  if (lineage.timer) {
    clearTimeout(lineage.timer);
    lineage.timer = undefined;
  }

  // Keep keys mapped while waiting for in-flight grants to settle so racing
  // requests with the same cookie observe `lineage.invalidated === true`.
  const settledPromise = lineage.latest;
  try {
    await settledPromise;
  } catch {
    // Ignore grant errors during logout invalidation.
  }

  if (lineage.inFlight === 0) {
    scheduleLineageCleanup(queue, lineage, lineage.latest);
  }

  return lineage.currentToken;
}

/**
 * Synchronously marks an active or retained refresh-token lineage as
 * invalidated (for example after an `invalid_grant` rejection from the
 * identity provider) so queued and racing callers carrying the same spent
 * token fail fast without amplifying reuse-detection errors.
 */
export function markRefreshLineageInvalidated(
  config: Config,
  refreshToken: string,
): void {
  const queue = getQueue(config);
  const lineage = queue.get(refreshToken);
  if (lineage) {
    lineage.invalidated = true;
    if (lineage.timer) {
      clearTimeout(lineage.timer);
      lineage.timer = undefined;
    }
    if (lineage.inFlight === 0) {
      scheduleLineageCleanup(queue, lineage, lineage.latest);
    }
    return;
  }

  if (evictSettledLineagesIfAvailable(queue)) {
    const tombstone: RefreshTokenLineage = {
      latest: Promise.resolve(refreshToken),
      currentToken: refreshToken,
      revision: 0,
      keys: [refreshToken],
      inFlight: 0,
      invalidated: true,
    };
    queue.set(refreshToken, tombstone);
    scheduleLineageCleanup(queue, tombstone, tombstone.latest);
  }
}

/**
 * Returns whether `refreshToken` is marked invalidated by logout or provider
 * rejection (`invalid_grant`) in the local worker's refresh queue.
 */
export function isRefreshLineageInvalidated(
  config: Config,
  refreshToken: string,
): boolean {
  return queues.get(config)?.get(refreshToken)?.invalidated ?? false;
}

function scheduleLineageCleanup(
  queue: RefreshGrantQueue,
  lineage: RefreshTokenLineage,
  expectedLatest: Promise<string>,
): void {
  if (lineage.timer) {
    clearTimeout(lineage.timer);
  }

  const timer = setTimeout(() => {
    if (lineage.latest !== expectedLatest || lineage.inFlight > 0) {
      return;
    }
    removeLineage(queue, lineage);
  }, REFRESH_TOKEN_ROTATION_GRACE_SECONDS * 1000);
  timer.unref?.();
  lineage.timer = timer;
}

function addLineageKey(
  queue: RefreshGrantQueue,
  lineage: RefreshTokenLineage,
  key: string,
): void {
  const existingIndex = lineage.keys.indexOf(key);
  if (existingIndex !== -1) {
    lineage.keys.splice(existingIndex, 1);
  }
  lineage.keys.push(key);
  queue.set(key, lineage);

  while (lineage.keys.length > MAX_KEYS_PER_LINEAGE) {
    const evicted = lineage.keys.shift();
    if (evicted && queue.get(evicted) === lineage) {
      queue.delete(evicted);
    }
  }
}

function removeLineage(
  queue: RefreshGrantQueue,
  lineage: RefreshTokenLineage,
): void {
  if (lineage.timer) {
    clearTimeout(lineage.timer);
    lineage.timer = undefined;
  }

  for (const key of lineage.keys) {
    if (queue.get(key) === lineage) {
      queue.delete(key);
    }
  }
  lineage.keys.length = 0;
}

function evictSettledLineagesIfAvailable(queue: RefreshGrantQueue): boolean {
  const distinct = new Set(queue.values());
  if (distinct.size < MAX_LINEAGES) {
    return true;
  }

  for (const candidate of distinct) {
    if (candidate.inFlight > 0) {
      continue;
    }
    removeLineage(queue, candidate);
    distinct.delete(candidate);
    if (distinct.size < MAX_LINEAGES) {
      return true;
    }
  }

  return distinct.size < MAX_LINEAGES;
}

function evictSettledLineagesOrReject(queue: RefreshGrantQueue): void {
  if (!evictSettledLineagesIfAvailable(queue)) {
    throw new RefreshGrantQueueCapacityError();
  }
}

function getQueue(config: Config): RefreshGrantQueue {
  let queue = queues.get(config);
  if (!queue) {
    queue = new Map();
    queues.set(config, queue);
  }

  return queue;
}
