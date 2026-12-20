/**
 * Cross-tab and in-tab authentication state synchronization for browser caches.
 *
 * Uses `BroadcastChannel` when available and falls back to `localStorage`
 * `storage` events so logout and identity changes invalidate cached access
 * tokens and user profiles across every open tab on the same origin.
 */

export type AuthStateChangeReason = 'logout' | 'identity-change' | 'clear';

export type AuthStateChangeEvent = {
  reason: AuthStateChangeReason;
  subject?: string | null;
  timestamp: number;
};

export type AuthStateChangeListener = (event: AuthStateChangeEvent) => void;

export const AUTH_SYNC_CHANNEL_NAME = 'mondo-auth:state';
export const AUTH_SYNC_STORAGE_KEY = 'mondo-auth:state-event';

type StoredSyncPayload = AuthStateChangeEvent & {
  nonce: string;
};

const listeners = new Set<AuthStateChangeListener>();
let channel: BroadcastChannel | undefined;
let storageListener: ((event: StorageEvent) => void) | undefined;
let lastTrackedSubject: string | null | undefined;
let sessionTerminatedNotified = false;
let eventCounter = 0;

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
): void {
  if (reason === 'logout') {
    lastTrackedSubject = null;
    sessionTerminatedNotified = true;
  } else if (reason === 'identity-change') {
    sessionTerminatedNotified = false;
    if (subject !== undefined) {
      lastTrackedSubject = subject;
    }
  }

  const event: AuthStateChangeEvent = {
    reason,
    subject,
    timestamp: Date.now(),
  };

  emitLocal(event);

  const payload: StoredSyncPayload = {
    ...event,
    nonce: `${event.timestamp}-${++eventCounter}-${Math.random().toString(36).slice(2)}`,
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
 * form and follows the 303 redirect, so other open tabs clear cached tokens
 * and profiles immediately. Does not prevent the native form submission.
 */
export function onLogoutFormSubmit(): void {
  notifyAuthStateChange('logout', null);
}

/**
 * Marks that this tab observed an active authenticated response (e.g., a 200
 * from `/auth/session` or `/auth/access-token`), allowing a subsequent
 * definitive 401 session failure to emit a fresh logout invalidation.
 */
export function markSessionActive(): void {
  sessionTerminatedNotified = false;
}

/**
 * Broadcasts a deduplicated `'logout'` invalidation when a route returns a
 * definitive session-termination failure (such as `401 ERR_MISSING_SESSION` or
 * `401 ERR_INVALID_REFRESH_TOKEN`), even for token-only clients that never
 * loaded a user profile.
 */
export function notifySessionTerminated(): void {
  if (sessionTerminatedNotified && lastTrackedSubject === null) {
    return;
  }

  notifyAuthStateChange('logout', null);
}

/**
 * Tracks the currently observed user subject (`sub`) in this tab and
 * broadcasts a cross-tab invalidation event whenever a signed-in user logs out
 * or switches to a different identity.
 */
export function trackUserSubject(subject: string | null | undefined): void {
  const normalized =
    typeof subject === 'string' && subject.length > 0 ? subject : null;

  if (normalized !== null) {
    sessionTerminatedNotified = false;
  }

  if (lastTrackedSubject === undefined) {
    lastTrackedSubject = normalized;
    return;
  }

  if (lastTrackedSubject !== null && normalized === null) {
    lastTrackedSubject = null;
    notifySessionTerminated();
    return;
  }

  if (
    lastTrackedSubject !== null &&
    normalized !== null &&
    lastTrackedSubject !== normalized
  ) {
    lastTrackedSubject = normalized;
    notifyAuthStateChange('identity-change', normalized);
    return;
  }

  lastTrackedSubject = normalized;
}

/**
 * Resets the in-memory tracked session state. Intended for test isolation.
 */
export function resetTrackedUserSubject(): void {
  lastTrackedSubject = undefined;
  sessionTerminatedNotified = false;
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

function attachCrossTabListeners(): void {
  if (!channel && typeof BroadcastChannel !== 'undefined') {
    try {
      channel = new BroadcastChannel(AUTH_SYNC_CHANNEL_NAME);
      channel.onmessage = (messageEvent: MessageEvent<unknown>) => {
        const parsed = parseSyncEvent(messageEvent.data);
        if (parsed) {
          applyRemoteSubject(parsed);
          emitLocal(parsed);
        }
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
        const parsed = parseSyncEvent(JSON.parse(storageEvent.newValue));
        if (parsed) {
          applyRemoteSubject(parsed);
          emitLocal(parsed);
        }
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
    lastTrackedSubject = null;
    sessionTerminatedNotified = true;
  } else if (event.reason === 'identity-change') {
    lastTrackedSubject = event.subject ?? null;
    sessionTerminatedNotified = false;
  }
}

function parseSyncEvent(value: unknown): AuthStateChangeEvent | undefined {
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
  };
}
