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
const seenNonces = new Set<string>();
let channel: BroadcastChannel | undefined;
let storageListener: ((event: StorageEvent) => void) | undefined;
let lastTrackedSubject: string | null | undefined;
let cachedProfile: { subject: string; generation: number } | undefined;
let refreshFailureLatched = false;
let missingSessionLatched = false;
let latchedSubject: string | null | undefined;
let observedSignedOutSinceLatch = false;
let logoutPending: LogoutPendingState | undefined;
let authGeneration = 0;
let eventCounter = 0;

function settleExpiredLogoutPending(): void {
  if (logoutPending && Date.now() >= logoutPending.expiresAt) {
    logoutPending = undefined;
    authGeneration += 1;
  }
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
  listeners.add(listener);
  attachCrossTabListeners();

  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) {
      detachCrossTabListeners();
    }
  };
}

/** Caches also need to discard work started between duplicate sign-out reports. */
export function subscribeAuthCache(
  listener: AuthStateChangeListener,
): () => void {
  cacheListeners.add(listener);
  const unsubscribe = subscribeAuthStateChange(listener);
  return () => {
    cacheListeners.delete(listener);
    unsubscribe();
  };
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
  settleExpiredLogoutPending();
  authGeneration += 1;

  const isPendingLogout = reason === 'logout' && options?.pending !== false;

  if (reason === 'logout') {
    const outgoingSubject = lastTrackedSubject ?? null;
    if (!refreshFailureLatched && !missingSessionLatched) {
      latchedSubject = lastTrackedSubject;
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
    lastTrackedSubject = null;
  } else if (reason === 'identity-change') {
    refreshFailureLatched = false;
    missingSessionLatched = false;
    latchedSubject = undefined;
    observedSignedOutSinceLatch = false;
    logoutPending = undefined;
    if (subject !== undefined) {
      lastTrackedSubject = subject;
    }
  }

  const wireEvent: AuthStateChangeEvent = {
    reason,
    subject,
    timestamp: Date.now(),
  };

  emitLocal(source ? { ...wireEvent, source } : wireEvent);
  broadcast(wireEvent, options);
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
  refreshFailureLatched = false;
  missingSessionLatched = false;
  latchedSubject = undefined;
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
  const event = {
    reason: 'logout',
    subject: null,
    timestamp: Date.now(),
  } as const;
  emitLocal({ ...event, source }, cacheListeners);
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
  lastTrackedSubject = null;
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

// The profile query can be garbage collected or hidden by a projection
// refusal while a token is still cached. Remember only the subject, without
// treating a preload as a successful sign-in or rearming a terminal failure.
export function rememberCachedSubject(subject: string): void {
  cachedProfile = { subject, generation: getAuthGeneration() };
}

/**
 * Tracks the currently observed user subject (`sub`) in this tab and
 * broadcasts a cross-tab invalidation event whenever a signed-in user logs out
 * or switches to a different identity.
 */
export function trackUserSubject(
  subject: string | null | undefined,
  source?: AuthStateChangeSource,
  previousSubject?: string,
): void {
  const normalized =
    typeof subject === 'string' && subject.length > 0 ? subject : null;
  const cachedSubject =
    cachedProfile?.generation === authGeneration
      ? cachedProfile.subject
      : undefined;
  cachedProfile = undefined;

  if (normalized === null) {
    if (lastTrackedSubject !== undefined && lastTrackedSubject !== null) {
      lastTrackedSubject = null;
      reportMissingSession(source);
    } else {
      lastTrackedSubject = null;
    }
    if (refreshFailureLatched || missingSessionLatched) {
      observedSignedOutSinceLatch = true;
    }
    return;
  }

  // A cached profile can predate the most recent imperative observation.
  if (
    (previousSubject && previousSubject !== normalized) ||
    (cachedSubject && cachedSubject !== normalized)
  ) {
    notifyAuthStateChange('identity-change', normalized, source);
    return;
  }

  if (refreshFailureLatched || missingSessionLatched) {
    if (observedSignedOutSinceLatch) {
      refreshFailureLatched = false;
      missingSessionLatched = false;
      latchedSubject = undefined;
      observedSignedOutSinceLatch = false;
      lastTrackedSubject = normalized;
      return;
    }

    if (latchedSubject === undefined || latchedSubject === null) {
      latchedSubject = normalized;
      lastTrackedSubject = normalized;
      return;
    }

    if (normalized === latchedSubject) {
      lastTrackedSubject = normalized;
      return;
    }

    refreshFailureLatched = false;
    missingSessionLatched = false;
    latchedSubject = undefined;
    observedSignedOutSinceLatch = false;
    lastTrackedSubject = normalized;
    notifyAuthStateChange('identity-change', normalized, source);
    return;
  }

  const previous = lastTrackedSubject;
  lastTrackedSubject = normalized;
  if (previous && previous !== normalized) {
    notifyAuthStateChange('identity-change', normalized, source);
  }
}

/**
 * Resets the in-memory tracked session state. Intended for test isolation.
 */
export function resetTrackedUserSubject(): void {
  lastTrackedSubject = undefined;
  cachedProfile = undefined;
  refreshFailureLatched = false;
  missingSessionLatched = false;
  latchedSubject = undefined;
  observedSignedOutSinceLatch = false;
  logoutPending = undefined;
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

function emitLocal(event: AuthStateChangeEvent, targets = listeners): void {
  for (const listener of [...targets]) {
    try {
      listener(event);
    } catch {
      // Isolate individual listener failures so all caches still clear.
    }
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
  const repeated =
    parsed.event.reason === 'logout' &&
    parsed.pending === false &&
    (parsed.sessionMissing === true
      ? missingSessionLatched
      : parsed.sessionMissing === false && refreshFailureLatched);
  authGeneration += 1;
  applyRemoteSubject(parsed.event, parsed.pending, parsed.sessionMissing);
  emitLocal(parsed.event, repeated ? cacheListeners : listeners);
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
    const outgoingSubject = lastTrackedSubject ?? null;
    if (!refreshFailureLatched && !missingSessionLatched) {
      latchedSubject = lastTrackedSubject;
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
    lastTrackedSubject = null;
  } else if (event.reason === 'identity-change') {
    refreshFailureLatched = false;
    missingSessionLatched = false;
    latchedSubject = undefined;
    observedSignedOutSinceLatch = false;
    logoutPending = undefined;
    lastTrackedSubject = event.subject ?? null;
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
