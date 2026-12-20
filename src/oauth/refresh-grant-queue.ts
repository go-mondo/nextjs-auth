import type { Config } from '../config/types';

/**
 * Seconds a rotated refresh token is remembered after its grants settle, so a
 * request that still carries the previous token in its cookie can use it.
 */
export const REFRESH_TOKEN_ROTATION_GRACE_SECONDS = 15;

/**
 * Maximum number of historical refresh-token keys retained per lineage.
 * Oldest keys are evicted once exceeded so memory and old-token retention stay bounded.
 */
export const MAX_KEYS_PER_LINEAGE = 5;

/**
 * Maximum number of distinct refresh-token lineages retained per auth client
 * instance. Oldest lineages are evicted when this bound is reached.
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
 * Refresh tokens issued from one another, sharing the latest one.
 */
type RefreshTokenLineage = {
  /** Resolves to the newest refresh token once queued grants settle. */
  latest: Promise<string>;

  /** Most recent settled refresh token, updated immediately on rotation. */
  currentToken: string;

  /** Bounded FIFO list of refresh tokens in this lineage pointing here. */
  keys: string[];

  /** Active cleanup timer for this lineage, if scheduled. */
  timer?: ReturnType<typeof setTimeout>;

  /** Whether logout invalidated this lineage. */
  invalidated: boolean;
};

type RefreshGrantQueue = Map<string, RefreshTokenLineage>;

const queues = new WeakMap<Config, RefreshGrantQueue>();

/**
 * Runs refresh grants for one refresh token one at a time.
 *
 * When the server rotates refresh tokens, two concurrent grants with the same
 * token would make the second fail with `invalid_grant`. Queued grants instead
 * use the refresh token the previous grant returned. Old-token retention is
 * strictly bounded by time, key count, and lineage count, and logout cancels
 * pending/delayed grants for the lineage.
 *
 * Note: This coordinates requests within one worker process. Across multiple
 * workers, an identity provider with strict single-use refresh tokens may
 * reject concurrent rotations with `invalid_grant`, which surfaces cleanly as
 * `ERR_INVALID_REFRESH_TOKEN`.
 *
 * @param config - Auth client instance that owns the queue.
 * @param refreshToken - Refresh token stored in the caller's session.
 * @param grant - Performs the refresh grant with the token to use.
 * @returns The grant's tokens and the refresh token to persist.
 */
export async function queueRefreshGrant<
  Tokens extends { refresh_token?: string },
>(
  config: Config,
  refreshToken: string,
  grant: (refreshToken: string) => Promise<Tokens>,
): Promise<{ tokens: Tokens; refreshToken: string }> {
  const queue = getQueue(config);
  let lineage = queue.get(refreshToken);

  if (!lineage) {
    evictOldestLineagesIfNeeded(queue);
    lineage = {
      latest: Promise.resolve(refreshToken),
      currentToken: refreshToken,
      keys: [refreshToken],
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

  const result = previous.then(async (current) => {
    if (activeLineage.invalidated) {
      throw new RefreshGrantInvalidatedError();
    }

    const tokens = await grant(current);
    const next = tokens.refresh_token ?? current;

    if (activeLineage.invalidated) {
      // Capture the newest rotated token so an awaiting logout can revoke it,
      // then reject this delayed refresh so it never persists or returns tokens.
      activeLineage.currentToken = next;
      throw new RefreshGrantInvalidatedError();
    }

    activeLineage.currentToken = next;
    addLineageKey(queue, activeLineage, next);

    return { tokens, refreshToken: next };
  });

  const latest = result.then(
    ({ refreshToken: next }) => next,
    () => activeLineage.currentToken,
  );
  activeLineage.latest = latest;

  void latest.then(() => {
    if (activeLineage.invalidated) {
      removeLineage(queue, activeLineage);
      return;
    }
    if (activeLineage.latest !== latest) {
      return;
    }

    const timer = setTimeout(() => {
      if (activeLineage.latest !== latest) {
        return;
      }
      removeLineage(queue, activeLineage);
    }, REFRESH_TOKEN_ROTATION_GRACE_SECONDS * 1000);
    timer.unref?.();
    activeLineage.timer = timer;
  });

  return result;
}

/**
 * Invalidates any queued or retained refresh-token lineage for `refreshToken`
 * during logout, returning the latest rotated token (waiting for an in-flight
 * grant if one is running) so the caller can revoke the newest token at the
 * identity provider.
 */
export async function invalidateRefreshToken(
  config: Config,
  refreshToken: string,
): Promise<string> {
  const queue = queues.get(config);
  if (!queue) {
    return refreshToken;
  }

  const lineage = queue.get(refreshToken);
  if (!lineage) {
    return refreshToken;
  }

  lineage.invalidated = true;
  if (lineage.timer) {
    clearTimeout(lineage.timer);
    lineage.timer = undefined;
  }

  removeLineage(queue, lineage);

  try {
    await lineage.latest;
  } catch {
    // Ignore grant errors during logout invalidation.
  }

  return lineage.currentToken;
}

/**
 * Returns whether `refreshToken` is still valid (not invalidated by logout) in
 * the local worker's refresh queue.
 */
export function isRefreshLineageInvalidated(
  config: Config,
  refreshToken: string,
): boolean {
  return queues.get(config)?.get(refreshToken)?.invalidated ?? false;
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

function evictOldestLineagesIfNeeded(queue: RefreshGrantQueue): void {
  const distinct = new Set(queue.values());
  if (distinct.size < MAX_LINEAGES) {
    return;
  }

  for (const candidate of distinct) {
    removeLineage(queue, candidate);
    distinct.delete(candidate);
    if (distinct.size < MAX_LINEAGES) {
      break;
    }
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
