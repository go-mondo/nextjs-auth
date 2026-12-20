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
  } else if (reason === 'identity-change' && subject !== undefined) {
    lastTrackedSubject = subject;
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
 * Tracks the currently observed user subject (`sub`) in this tab and
 * broadcasts a cross-tab invalidation event whenever a signed-in user logs out
 * or switches to a different identity.
 */
export function trackUserSubject(subject: string | null | undefined): void {
  const normalized =
    typeof subject === 'string' && subject.length > 0 ? subject : null;

  if (lastTrackedSubject === undefined) {
    lastTrackedSubject = normalized;
    return;
  }

  if (lastTrackedSubject !== null && normalized === null) {
    lastTrackedSubject = null;
    notifyAuthStateChange('logout', null);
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
 * Resets the in-memory tracked subject. Intended for test isolation.
 */
export function resetTrackedUserSubject(): void {
  lastTrackedSubject = undefined;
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
  } else if (event.reason === 'identity-change') {
    lastTrackedSubject = event.subject ?? null;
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
