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

type StoredSyncPayload = AuthStateChangeEvent & {
  nonce: string;
};

const listeners = new Set<AuthStateChangeListener>();
const seenNonces = new Set<string>();
let channel: BroadcastChannel | undefined;
let storageListener: ((event: StorageEvent) => void) | undefined;
let lastTrackedSubject: string | null | undefined;
let terminalTokenFailureLatched = false;
let latchedSubject: string | null | undefined;
let observedSignedOutSinceLatch = false;
let authGeneration = 0;
let eventCounter = 0;

/**
 * Monotonic generation incremented on every auth state invalidation event.
 */
export function getAuthGeneration(): number {
  return authGeneration;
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

/**
 * Broadcasts an authentication state change (such as logout or account switch)
 * to all listeners in the current tab and across other same-origin tabs.
 */
export function notifyAuthStateChange(
  reason: AuthStateChangeReason = 'logout',
  subject: string | null = null,
  source?: AuthStateChangeSource,
): void {
  authGeneration += 1;

  if (reason === 'logout') {
    if (!terminalTokenFailureLatched) {
      latchedSubject = lastTrackedSubject;
      observedSignedOutSinceLatch = false;
    }
    lastTrackedSubject = null;
    terminalTokenFailureLatched = true;
  } else if (reason === 'identity-change') {
    terminalTokenFailureLatched = false;
    latchedSubject = undefined;
    observedSignedOutSinceLatch = false;
    if (subject !== undefined) {
      lastTrackedSubject = subject;
    }
  }

  const wireEvent: AuthStateChangeEvent = {
    reason,
    subject,
    timestamp: Date.now(),
  };

  const nonce = `${wireEvent.timestamp}-${++eventCounter}-${Math.random().toString(36).slice(2)}`;
  recordNonce(nonce);

  emitLocal(source ? { ...wireEvent, source } : wireEvent);

  const payload: StoredSyncPayload = {
    ...wireEvent,
    nonce,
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
  terminalTokenFailureLatched = false;
  latchedSubject = undefined;
  observedSignedOutSinceLatch = false;
}

/**
 * Broadcasts a latched `'logout'` invalidation when a route returns a
 * definitive session or refresh-token failure (such as `401 ERR_MISSING_SESSION`
 * or `401 ERR_INVALID_REFRESH_TOKEN`), even for token-only clients that never
 * loaded a user profile.
 *
 * Stays latched until either a token is successfully acquired or a genuine
 * session transition occurs, preventing refetch loops when a revoked refresh
 * token coexists with a valid local session cookie.
 */
export function notifySessionTerminated(source?: AuthStateChangeSource): void {
  if (terminalTokenFailureLatched) {
    return;
  }

  notifyAuthStateChange('logout', null, source);
}

/**
 * Tracks the currently observed user subject (`sub`) in this tab and
 * broadcasts a cross-tab invalidation event whenever a signed-in user logs out
 * or switches to a different identity.
 */
export function trackUserSubject(
  subject: string | null | undefined,
  source?: AuthStateChangeSource,
): void {
  const normalized =
    typeof subject === 'string' && subject.length > 0 ? subject : null;

  if (normalized === null) {
    if (lastTrackedSubject !== undefined && lastTrackedSubject !== null) {
      lastTrackedSubject = null;
      notifySessionTerminated(source);
    } else {
      lastTrackedSubject = null;
    }
    if (terminalTokenFailureLatched) {
      observedSignedOutSinceLatch = true;
    }
    return;
  }

  if (terminalTokenFailureLatched) {
    if (observedSignedOutSinceLatch) {
      terminalTokenFailureLatched = false;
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

    terminalTokenFailureLatched = false;
    latchedSubject = undefined;
    observedSignedOutSinceLatch = false;
    lastTrackedSubject = normalized;
    notifyAuthStateChange('identity-change', normalized, source);
    return;
  }

  if (lastTrackedSubject === undefined || lastTrackedSubject === null) {
    lastTrackedSubject = normalized;
    return;
  }

  if (lastTrackedSubject !== normalized) {
    lastTrackedSubject = normalized;
    notifyAuthStateChange('identity-change', normalized, source);
    return;
  }

  lastTrackedSubject = normalized;
}

/**
 * Resets the in-memory tracked session state. Intended for test isolation.
 */
export function resetTrackedUserSubject(): void {
  lastTrackedSubject = undefined;
  terminalTokenFailureLatched = false;
  latchedSubject = undefined;
  observedSignedOutSinceLatch = false;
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

function emitLocal(event: AuthStateChangeEvent): void {
  for (const listener of [...listeners]) {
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

  authGeneration += 1;
  applyRemoteSubject(parsed.event);
  emitLocal(parsed.event);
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

function applyRemoteSubject(event: AuthStateChangeEvent): void {
  if (event.reason === 'logout') {
    if (!terminalTokenFailureLatched) {
      latchedSubject = lastTrackedSubject;
      observedSignedOutSinceLatch = false;
    }
    lastTrackedSubject = null;
    terminalTokenFailureLatched = true;
  } else if (event.reason === 'identity-change') {
    terminalTokenFailureLatched = false;
    latchedSubject = undefined;
    observedSignedOutSinceLatch = false;
    lastTrackedSubject = event.subject ?? null;
  }
}

function parseSyncPayload(
  value: unknown,
): { event: AuthStateChangeEvent; nonce?: string } | undefined {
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
  };
}
