/**
 * Cross-tab and in-tab authentication state synchronization for browser caches.
 *
 * Uses `BroadcastChannel` when available and falls back to `localStorage`
 * `storage` events so logout and identity changes invalidate cached access
 * tokens and user profiles across every open tab on the same origin, with
 * event-nonce deduplication across transports.
 */

export type AuthStateChangeReason = 'logout' | 'identity-change' | 'clear';

export type AuthStateChangeSource = {
  queryClient?: unknown;
  queryHash?: string;
};

export type AuthStateChangeEvent = {
  reason: AuthStateChangeReason;
  subject?: string | null;
  timestamp: number;
  /**
   * Local-only metadata identifying the TanStack Query that initiated a
   * terminal failure notification. Never serialized across tabs.
   */
  source?: AuthStateChangeSource;
};

export type AuthStateChangeListener = (event: AuthStateChangeEvent) => void;

export const AUTH_SYNC_CHANNEL_NAME = 'mondo-auth:state';
export const AUTH_SYNC_STORAGE_KEY = 'mondo-auth:state-event';

const MAX_SEEN_NONCES = 200;

/**
 * Duration (ms) during which a client-initiated or cross-tab logout suppresses
 * outgoing-account `200` responses (e.g. from window-focus refetches while a
 * logout POST is still in flight on the server) until the server confirms
 * sign-out (`401`) or an identity change occurs.
 */
const LOGOUT_PENDING_WINDOW_MS = 10_000;

type StoredSyncPayload = AuthStateChangeEvent & {
  nonce: string;
  pending?: boolean;
  sessionMissing?: boolean;
};

type LogoutPendingState = {
  subject: string | null;
  expiresAt: number;
};

const listeners = new Set<AuthStateChangeListener>();
const cacheListeners = new Set<AuthStateChangeListener>();
const generationListeners = new Set<AuthStateChangeListener>();
const seenNonces = new Set<string>();
let channel: BroadcastChannel | undefined;
let storageListener: ((event: StorageEvent) => void) | undefined;
let lastIdentity: ProfileIdentity | null | undefined;
let cachedProfile:
  | { identity: ProfileIdentity; generation: number }
  | undefined;
let refreshFailureLatched = false;
let missingSessionLatched = false;
let latchedIdentity: ProfileIdentity | null | undefined;
let observedSignedOutSinceLatch = false;
let logoutPending: LogoutPendingState | undefined;
let lastExpiredPendingLogout:
  | { generation: number; subject: string | null }
  | undefined;
let authGeneration = 0;
let invalidationGeneration = 0;
let eventCounter = 0;

function settleExpiredLogoutPending(): void {
  if (logoutPending && Date.now() >= logoutPending.expiresAt) {
    const expiredSubject = logoutPending.subject;
    logoutPending = undefined;
    authGeneration += 1;
    lastExpiredPendingLogout = {
      generation: authGeneration,
      subject: expiredSubject,
    };
  }
}

/**
 * Returns the expired pending-logout subject when `authGeneration` moved since
 * `startGeneration` solely because a pending-logout window timed out (with no
 * intervening logout, identity change, or clear event).
 */
export function getExpiredPendingLogoutSince(
  startGeneration: number,
): { subject: string | null } | undefined {
  const current = getAuthGeneration();
  if (
    lastExpiredPendingLogout &&
    current === startGeneration + 1 &&
    lastExpiredPendingLogout.generation === current
  ) {
    return { subject: lastExpiredPendingLogout.subject };
  }
  return undefined;
}

/**
 * Monotonic generation incremented on every auth state invalidation event
 * (and on pending-logout settlement/expiry). Settles any expired pending
 * logout before returning so new requests started after timeout do not
 * self-invalidate.
 */
export function getAuthGeneration(): number {
  settleExpiredLogoutPending();
  return authGeneration;
}

export function isCurrentAuthGeneration(generation: number): boolean {
  return generation === getAuthGeneration();
}

/**
 * Monotonic generation incremented only when an auth invalidation event is
 * dispatched to cache/generation subscribers. Pure (no clock check or state
 * mutation), so it is safe to pass directly to React's `useSyncExternalStore`.
 */
export function getInvalidationGeneration(): number {
  return invalidationGeneration;
}

export function isCurrentInvalidationGeneration(generation: number): boolean {
  return generation === invalidationGeneration;
}

// React must re-read the cache even when another observer interrupted
// TanStack's notification loop or the consumer filters data notifications.
export function subscribeAuthGeneration(notify: () => void): () => void {
  return subscribe(generationListeners, notify);
}

/**
 * Returns `true` while a client-initiated or cross-tab logout is in progress
 * and has not yet been confirmed by a server `401` or identity transition.
 */
export function isLogoutPending(): boolean {
  settleExpiredLogoutPending();
  return logoutPending !== undefined;
}

/**
 * Returns `true` when a pending logout should suppress a `200` profile
 * response for `subject` (same outgoing user, or unknown subject while logout
 * is in flight). Returns `false` for a genuinely different incoming user.
 */
export function isLogoutPendingForSubject(subject: string | null): boolean {
  if (!isLogoutPending() || !logoutPending) {
    return false;
  }
  if (logoutPending.subject === null || subject === null) {
    return true;
  }
  return logoutPending.subject === subject;
}

/**
 * Marks any in-flight logout as completed (for example after the server
 * confirms `401` or a different user signs in), advancing `authGeneration`
 * on the pending -> confirmed transition so delayed requests started during
 * pending logout cannot repopulate caches even when notifications are
 * deduplicated.
 */
export function clearLogoutPending(): void {
  if (logoutPending !== undefined) {
    logoutPending = undefined;
    authGeneration += 1;
  }
}

/**
 * Subscribes to authentication state invalidation events originating in this
 * tab or another same-origin tab.
 *
 * @returns An unsubscribe function that cleans up listeners when no
 * subscribers remain.
 */
export function subscribeAuthStateChange(
  listener: AuthStateChangeListener,
): () => void {
  return subscribe(listeners, listener);
}

function subscribe(
  targets: Set<AuthStateChangeListener>,
  listener: AuthStateChangeListener,
): () => void {
  targets.add(listener);
  attachCrossTabListeners();

  return () => {
    targets.delete(listener);
    if (
      listeners.size === 0 &&
      cacheListeners.size === 0 &&
      generationListeners.size === 0
    ) {
      detachCrossTabListeners();
    }
  };
}

/** Caches also need to discard work started between duplicate sign-out reports. */
export function subscribeAuthCache(
  listener: AuthStateChangeListener,
): () => void {
  return subscribe(cacheListeners, listener);
}

/**
 * Broadcasts an authentication state change (such as logout or account switch)
 * to all listeners in the current tab and across other same-origin tabs.
 */
export function notifyAuthStateChange(
  reason: AuthStateChangeReason = 'logout',
  subject: string | null = null,
  source?: AuthStateChangeSource,
  options?: { pending?: boolean; sessionMissing?: boolean },
): void {
  publishAuthStateChange(reason, subject, source, options);
}

function publishAuthStateChange(
  reason: AuthStateChangeReason,
  subject: string | null,
  source?: AuthStateChangeSource,
  options?: {
    pending?: boolean;
    sessionMissing?: boolean;
    commitProfile?: () => void;
    identity?: ProfileIdentity;
  },
): number {
  settleExpiredLogoutPending();
  const outgoing = cachedIdentity() ?? lastIdentity;
  authGeneration += 1;
  invalidationGeneration += 1;
  lastExpiredPendingLogout = undefined;

  const isPendingLogout = reason === 'logout' && options?.pending !== false;

  if (reason === 'logout') {
    const outgoingSubject = outgoing?.subject ?? subject ?? null;
    if (!refreshFailureLatched && !missingSessionLatched) {
      latchedIdentity =
        outgoing ?? (outgoingSubject ? { subject: outgoingSubject } : outgoing);
      observedSignedOutSinceLatch = false;
    }
    if (isPendingLogout) {
      logoutPending = {
        subject: outgoingSubject,
        expiresAt: Date.now() + LOGOUT_PENDING_WINDOW_MS,
      };
      refreshFailureLatched = true;
      // Keep missingSessionLatched false until the server confirms sign-out
      // so an unconfirmed pending logout that expires after 10s still arms the
      // first confirmed missing-session invalidation.
    } else {
      if (options?.sessionMissing !== false) {
        logoutPending = undefined;
      }
      refreshFailureLatched = true;
      if (options?.sessionMissing === true) {
        missingSessionLatched = true;
      }
    }
    lastIdentity = null;
  } else if (reason === 'identity-change') {
    resetTerminalFailures();
    logoutPending = undefined;
    lastIdentity = options?.identity ?? (subject ? { subject } : null);
  }

  const wireEvent: AuthStateChangeEvent = {
    reason,
    subject,
    timestamp: Date.now(),
  };

  const generation = authGeneration;
  try {
    emitLocal(
      source ? { ...wireEvent, source } : wireEvent,
      false,
      options?.commitProfile,
    );
  } finally {
    if (authGeneration === generation) broadcast(wireEvent, options);
  }
  // Return the generation this transition owns, even if a listener has
  // already superseded it by the time we return.
  return generation;
}

function broadcast(
  wireEvent: AuthStateChangeEvent,
  options?: { pending?: boolean; sessionMissing?: boolean },
) {
  const { reason } = wireEvent;
  const nonce = `${wireEvent.timestamp}-${++eventCounter}-${Math.random().toString(36).slice(2)}`;
  recordNonce(nonce);
  const payload: StoredSyncPayload = {
    ...wireEvent,
    nonce,
    ...(reason === 'logout' && options?.pending === false
      ? { pending: false }
      : {}),
    ...(reason === 'logout' && typeof options?.sessionMissing === 'boolean'
      ? { sessionMissing: options.sessionMissing }
      : {}),
  };

  if (typeof BroadcastChannel !== 'undefined') {
    try {
      const target = channel ?? new BroadcastChannel(AUTH_SYNC_CHANNEL_NAME);
      target.postMessage(payload);
      if (!channel) {
        target.close();
      }
    } catch {
      // Ignore environments where BroadcastChannel is restricted.
    }
  }

  if (typeof window !== 'undefined') {
    try {
      window.localStorage?.setItem(
        AUTH_SYNC_STORAGE_KEY,
        JSON.stringify(payload),
      );
    } catch {
      // Ignore storage quota or private browsing errors.
    }
  }
}

/**
 * Convenience handler to attach to logout forms (`<form action="/auth/logout"
 * method="post" onSubmit={onLogoutFormSubmit}>`).
 *
 * Broadcasts a `'logout'` event synchronously before the browser submits the
 * form and follows the 303 redirect, so other open tabs cancel and clear cached
 * tokens and profiles without refetching the outgoing account while the POST
 * is still in flight. Does not prevent the native form submission.
 */
export function onLogoutFormSubmit(): void {
  notifyAuthStateChange('logout', null);
}

/**
 * Rearms terminal token-failure notifications after a successful access-token
 * response. Note that a 200 from `/auth/session` for the same subject does NOT
 * call this, because a revoked refresh token can coexist with a valid local
 * session cookie.
 */
export function markTokenAcquired(): void {
  // A rejected refresh does not end the local session. A usable default
  // token can arrive before the next profile, so keep its comparison point.
  if (refreshFailureLatched && !observedSignedOutSinceLatch) {
    lastIdentity ??= latchedIdentity;
  }
  resetTerminalFailures();
}

function resetTerminalFailures(): void {
  refreshFailureLatched = false;
  missingSessionLatched = false;
  latchedIdentity = undefined;
  observedSignedOutSinceLatch = false;
}

/**
 * Broadcasts a latched `'logout'` invalidation when a route returns a
 * definitive session or refresh-token failure (such as `401 ERR_MISSING_SESSION`
 * or `401 ERR_INVALID_REFRESH_TOKEN`), even for token-only clients that never
 * loaded a user profile.
 *
 * Distinguishes the first confirmed missing session (`sessionMissing: true`)
 * from an earlier refresh-token rejection (`ERR_INVALID_REFRESH_TOKEN`) so
 * caches and in-flight requests started while the local session was still
 * valid are invalidated on the transition, while still deduplicating repeated
 * failures of the same kind.
 */
export function notifySessionTerminated(
  source?: AuthStateChangeSource,
  options?: { sessionMissing?: boolean },
): void {
  if (options?.sessionMissing === true) {
    reportMissingSession(source);
    return;
  }

  if (refreshFailureLatched || missingSessionLatched) {
    repeatTerminalFailure(source, false);
    return;
  }

  notifyAuthStateChange('logout', null, source, {
    pending: false,
    sessionMissing: false,
  });
}

// A peer may have signed back in since our last failure. Always tell peers
// and discard intervening local work, even when public listeners were notified.
function repeatTerminalFailure(
  source: AuthStateChangeSource | undefined,
  sessionMissing: boolean,
): void {
  authGeneration += 1;
  invalidationGeneration += 1;
  const event = {
    reason: 'logout',
    subject: null,
    timestamp: Date.now(),
  } as const;
  const generation = authGeneration;
  emitLocal({ ...event, source }, true);
  if (generation === authGeneration)
    broadcast(event, { pending: false, sessionMissing });
}

/**
 * Records a server-confirmed missing session (HTTP 401 or explicit signed-out
 * JSON from `/auth/session`, or `401 ERR_MISSING_SESSION` from
 * `/auth/access-token`).
 *
 * Broadcasts a deduplicated `'logout'` invalidation even when no user profile
 * had previously been loaded or after an earlier `ERR_INVALID_REFRESH_TOKEN`
 * rejection, advancing `authGeneration` and clearing affected caches.
 */
export function reportMissingSession(source?: AuthStateChangeSource): void {
  const wasPendingLogout = isLogoutPending();
  logoutPending = undefined;
  lastIdentity = null;
  if (!missingSessionLatched && !wasPendingLogout) {
    notifyAuthStateChange('logout', null, source, {
      pending: false,
      sessionMissing: true,
    });
  } else {
    missingSessionLatched = true;
    refreshFailureLatched = true;
    repeatTerminalFailure(source, true);
  }
  observedSignedOutSinceLatch = true;
}

export type ProfileIdentity = { subject: string; tenant?: string };

export function profileIdentity(profile: unknown): ProfileIdentity | undefined {
  if (!profile || typeof profile !== 'object') return undefined;
  const { sub, tnt } = profile as Record<string, unknown>;
  if (typeof sub !== 'string' || !sub) return undefined;
  return {
    subject: sub,
    tenant: typeof tnt === 'string' && tnt ? tnt : undefined,
  };
}

// Some projections omit tnt. Compare tenants when both are known, retaining
// the last known tenant across projections that only include the subject.
export function identitiesDiffer(
  a: ProfileIdentity,
  b: ProfileIdentity,
): boolean {
  return (
    a.subject !== b.subject ||
    (a.tenant !== undefined && b.tenant !== undefined && a.tenant !== b.tenant)
  );
}

function cachedIdentity() {
  return cachedProfile?.generation === authGeneration
    ? cachedProfile.identity
    : undefined;
}

function switchIdentity(
  identity: ProfileIdentity,
  source?: AuthStateChangeSource,
  commitProfile?: () => void,
) {
  lastIdentity = identity;
  // Keep the wire format unchanged. Peers clear credentials and learn their
  // new tenant from their own session endpoint.
  return publishAuthStateChange('identity-change', identity.subject, source, {
    commitProfile,
    identity,
  });
}

// A profile can be collected or hidden by a 403 while its token is still
// cached. Compare a replacement before letting it supersede that evidence.
export function rememberCachedIdentity(
  identity: ProfileIdentity,
  source?: AuthStateChangeSource,
  commitProfile?: () => void,
): boolean {
  const generation = getAuthGeneration();
  const previous = cachedIdentity() ?? lastIdentity;
  if (previous && identitiesDiffer(previous, identity)) {
    if (!source || isLogoutPending()) return false;
    switchIdentity(identity, source, commitProfile);
    return true;
  }
  cachedProfile = {
    identity: identity.tenant ? identity : (previous ?? identity),
    generation,
  };
  return false;
}

/** Observe a confirmed profile, including tenant-only changes. */
export function trackUserIdentity(
  identity: ProfileIdentity | undefined,
  source?: AuthStateChangeSource,
  previous?: ProfileIdentity,
  commitProfile?: () => void,
): number {
  const cached = cachedIdentity();
  cachedProfile = undefined;
  if (!identity) {
    if (lastIdentity) reportMissingSession(source);
    lastIdentity = null;
    if (refreshFailureLatched || missingSessionLatched) {
      observedSignedOutSinceLatch = true;
    }
    return authGeneration;
  }

  if (
    (previous && identitiesDiffer(previous, identity)) ||
    (cached && identitiesDiffer(cached, identity))
  ) {
    return switchIdentity(identity, source, commitProfile);
  }

  if (refreshFailureLatched || missingSessionLatched) {
    if (observedSignedOutSinceLatch) {
      resetTerminalFailures();
    } else if (latchedIdentity && identitiesDiffer(latchedIdentity, identity)) {
      return switchIdentity(identity, source, commitProfile);
    } else {
      // A good profile for the same login does not rearm token failures.
      latchedIdentity = identity.tenant
        ? identity
        : (latchedIdentity ?? identity);
    }
  } else if (lastIdentity && identitiesDiffer(lastIdentity, identity)) {
    return switchIdentity(identity, source, commitProfile);
  }

  // A projection can omit tnt while a refresh failure is latched. Keep the
  // known tenant on the active identity before a token clears the latch.
  lastIdentity = identity.tenant
    ? identity
    : (latchedIdentity ?? cached ?? lastIdentity ?? identity);
  return authGeneration;
}

/**
 * Resets the in-memory tracked session state. Intended for test isolation.
 */
export function resetTrackedUserSubject(): void {
  authGeneration = 0;
  invalidationGeneration = 0;
  lastIdentity = undefined;
  cachedProfile = undefined;
  resetTerminalFailures();
  logoutPending = undefined;
  lastExpiredPendingLogout = undefined;
  seenNonces.clear();
}

function recordNonce(nonce: string): boolean {
  if (seenNonces.has(nonce)) {
    return false;
  }
  seenNonces.add(nonce);
  if (seenNonces.size > MAX_SEEN_NONCES) {
    const oldest = seenNonces.values().next().value;
    if (oldest !== undefined) {
      seenNonces.delete(oldest);
    }
  }
  return true;
}

// Invalidate across all clients before a profile write can synchronously
// notify a QueryObserver. Public callbacks run after the new profile is safe
// to cancel. A nested logout supersedes the remaining work for this event.
function emitLocal(
  event: AuthStateChangeEvent,
  cachesOnly = false,
  commitProfile?: () => void,
): void {
  const generation = authGeneration;
  const callbacks = cachesOnly ? [] : [...listeners];
  const notify = (targets: AuthStateChangeListener[]) => {
    for (const listener of targets) {
      if (generation !== authGeneration) return;
      try {
        listener(event);
      } catch {
        // Isolate individual listener failures so all caches still clear.
      }
    }
  };
  notify([...cacheListeners]);
  if (generation !== authGeneration) return;
  try {
    commitProfile?.();
  } finally {
    notify([...generationListeners]);
    notify(callbacks);
  }
}

function handleRemotePayload(raw: unknown): void {
  const parsed = parseSyncPayload(raw);
  if (!parsed) {
    return;
  }

  if (parsed.nonce && !recordNonce(parsed.nonce)) {
    return;
  }

  // Deduplicate at the receiver. The sender cannot know whether this tab
  // acquired new credentials since its previous terminal failure.
  const wasPendingLogout = isLogoutPending();
  const repeated =
    parsed.event.reason === 'logout' &&
    parsed.pending === false &&
    (parsed.sessionMissing === true
      ? missingSessionLatched || wasPendingLogout
      : parsed.sessionMissing === false && refreshFailureLatched);
  applyRemoteSubject(parsed.event, parsed.pending, parsed.sessionMissing);
  authGeneration += 1;
  invalidationGeneration += 1;
  lastExpiredPendingLogout = undefined;
  emitLocal(parsed.event, repeated);
}

function attachCrossTabListeners(): void {
  if (!channel && typeof BroadcastChannel !== 'undefined') {
    try {
      channel = new BroadcastChannel(AUTH_SYNC_CHANNEL_NAME);
      channel.onmessage = (messageEvent: MessageEvent<unknown>) => {
        handleRemotePayload(messageEvent.data);
      };
    } catch {
      channel = undefined;
    }
  }

  if (
    !storageListener &&
    typeof window !== 'undefined' &&
    typeof window.addEventListener === 'function'
  ) {
    storageListener = (storageEvent: StorageEvent) => {
      if (
        storageEvent.key !== AUTH_SYNC_STORAGE_KEY ||
        !storageEvent.newValue
      ) {
        return;
      }

      try {
        handleRemotePayload(JSON.parse(storageEvent.newValue));
      } catch {
        // Ignore malformed storage entries.
      }
    };
    window.addEventListener('storage', storageListener);
  }
}

function detachCrossTabListeners(): void {
  if (channel) {
    try {
      channel.close();
    } catch {
      // Ignore close errors.
    }
    channel = undefined;
  }

  if (
    storageListener &&
    typeof window !== 'undefined' &&
    typeof window.removeEventListener === 'function'
  ) {
    window.removeEventListener('storage', storageListener);
    storageListener = undefined;
  }
}

function applyRemoteSubject(
  event: AuthStateChangeEvent,
  pending?: boolean,
  sessionMissing?: boolean,
): void {
  if (event.reason === 'logout') {
    const outgoing = cachedIdentity() ?? lastIdentity;
    const outgoingSubject = outgoing?.subject ?? event.subject ?? null;
    if (!refreshFailureLatched && !missingSessionLatched) {
      latchedIdentity =
        outgoing ?? (outgoingSubject ? { subject: outgoingSubject } : outgoing);
      observedSignedOutSinceLatch = false;
    }
    if (pending !== false) {
      logoutPending = {
        subject: outgoingSubject,
        expiresAt: Date.now() + LOGOUT_PENDING_WINDOW_MS,
      };
      refreshFailureLatched = true;
    } else {
      if (sessionMissing !== false) {
        logoutPending = undefined;
      }
      refreshFailureLatched = true;
      if (sessionMissing === true) {
        // A later profile, even for the same subject, starts a new session.
        observedSignedOutSinceLatch = true;
        missingSessionLatched = true;
      }
    }
    lastIdentity = null;
  } else if (event.reason === 'identity-change') {
    resetTerminalFailures();
    logoutPending = undefined;
    lastIdentity = event.subject ? { subject: event.subject } : null;
  }
}

function parseSyncPayload(value: unknown):
  | {
      event: AuthStateChangeEvent;
      nonce?: string;
      pending?: boolean;
      sessionMissing?: boolean;
    }
  | undefined {
  if (!value || typeof value !== 'object') {
    return undefined;
  }

  const candidate = value as Record<string, unknown>;
  if (
    candidate.reason !== 'logout' &&
    candidate.reason !== 'identity-change' &&
    candidate.reason !== 'clear'
  ) {
    return undefined;
  }

  return {
    event: {
      reason: candidate.reason,
      subject:
        typeof candidate.subject === 'string' || candidate.subject === null
          ? candidate.subject
          : undefined,
      timestamp:
        typeof candidate.timestamp === 'number' &&
        Number.isFinite(candidate.timestamp)
          ? candidate.timestamp
          : Date.now(),
    },
    nonce: typeof candidate.nonce === 'string' ? candidate.nonce : undefined,
    pending:
      typeof candidate.pending === 'boolean' ? candidate.pending : undefined,
    sessionMissing:
      typeof candidate.sessionMissing === 'boolean'
        ? candidate.sessionMissing
        : undefined,
  };
}
