import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  AUTH_SYNC_CHANNEL_NAME,
  AUTH_SYNC_STORAGE_KEY,
  type AuthStateChangeEvent,
  isLogoutPending,
  notifyAuthStateChange,
  onLogoutFormSubmit,
  reportMissingSession,
  resetTrackedUserSubject,
  subscribeAuthStateChange,
  trackUserIdentity,
} from './auth-sync';

class MockBroadcastChannel {
  static instances: MockBroadcastChannel[] = [];
  onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
  closed = false;

  constructor(readonly name: string) {
    MockBroadcastChannel.instances.push(this);
  }

  postMessage(data: unknown) {
    for (const peer of MockBroadcastChannel.instances) {
      if (peer !== this && !peer.closed && peer.name === this.name) {
        peer.onmessage?.({ data } as MessageEvent<unknown>);
      }
    }
  }

  close() {
    this.closed = true;
    MockBroadcastChannel.instances = MockBroadcastChannel.instances.filter(
      (item) => item !== this,
    );
  }
}

describe('auth-sync cross-tab invalidation', () => {
  beforeEach(() => {
    MockBroadcastChannel.instances = [];
    resetTrackedUserSubject();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('broadcasts and receives logout and identity-change events via BroadcastChannel', () => {
    vi.stubGlobal('BroadcastChannel', MockBroadcastChannel);

    const received: AuthStateChangeEvent[] = [];
    const unsubscribe = subscribeAuthStateChange((event) => {
      received.push(event);
    });

    // Simulate a message sent from another tab on the same channel.
    const remoteTab = new MockBroadcastChannel(AUTH_SYNC_CHANNEL_NAME);
    remoteTab.postMessage({
      reason: 'logout',
      subject: null,
      timestamp: 12345,
    });
    // Malformed message is ignored safely.
    remoteTab.postMessage({ reason: 'unknown' });
    remoteTab.postMessage(null);

    expect(received).toEqual([
      { reason: 'logout', subject: null, timestamp: 12345 },
    ]);

    remoteTab.close();
    unsubscribe();
    expect(MockBroadcastChannel.instances).toHaveLength(0);
  });

  it('falls back to localStorage storage events when another tab updates storage', () => {
    const storageHandlers: Array<(event: StorageEvent) => void> = [];
    const storageMap = new Map<string, string>();

    vi.stubGlobal('window', {
      addEventListener: vi.fn(
        (type: string, handler: (e: StorageEvent) => void) => {
          if (type === 'storage') storageHandlers.push(handler);
        },
      ),
      removeEventListener: vi.fn(
        (type: string, handler: (e: StorageEvent) => void) => {
          if (type === 'storage') {
            const idx = storageHandlers.indexOf(handler);
            if (idx !== -1) storageHandlers.splice(idx, 1);
          }
        },
      ),
      localStorage: {
        setItem: vi.fn((key: string, value: string) => {
          storageMap.set(key, value);
        }),
      },
    });

    const received: AuthStateChangeEvent[] = [];
    const unsubscribe = subscribeAuthStateChange((event) => {
      received.push(event);
    });

    notifyAuthStateChange('identity-change', 'user_2');
    expect(storageMap.has(AUTH_SYNC_STORAGE_KEY)).toBe(true);

    // Simulate another tab firing a storage event.
    for (const handler of storageHandlers) {
      handler({
        key: 'unrelated-key',
        newValue: '{}',
      } as StorageEvent);
      handler({
        key: AUTH_SYNC_STORAGE_KEY,
        newValue: '{not-json',
      } as StorageEvent);
      handler({
        key: AUTH_SYNC_STORAGE_KEY,
        newValue: JSON.stringify({
          reason: 'logout',
          subject: null,
          timestamp: 999,
        }),
      } as StorageEvent);
    }

    expect(received).toEqual([
      expect.objectContaining({
        reason: 'identity-change',
        subject: 'user_2',
      }),
      { reason: 'logout', subject: null, timestamp: 999 },
    ]);

    unsubscribe();
    expect(storageHandlers).toHaveLength(0);
  });

  it('confirms pending logout and lets each peer deduplicate its public notifications', async () => {
    vi.stubGlobal('BroadcastChannel', MockBroadcastChannel);
    const peer = new MockBroadcastChannel(AUTH_SYNC_CHANNEL_NAME);
    const messages: unknown[] = [];
    peer.onmessage = ({ data }) => messages.push(data);
    const local = vi.fn();
    const off = subscribeAuthStateChange(local);
    try {
      trackUserIdentity({ subject: 'alice' });
      onLogoutFormSubmit();
      reportMissingSession();
      reportMissingSession();
      expect(local).toHaveBeenCalledTimes(1);
      expect(messages).toHaveLength(3);
      expect(messages[1]).toMatchObject({
        pending: false,
        sessionMissing: true,
      });
      resetTrackedUserSubject();
      trackUserIdentity({ subject: 'alice' });
      peer.postMessage(messages[0]);
      expect(isLogoutPending()).toBe(true);
      peer.postMessage(messages[1]);
      expect(isLogoutPending()).toBe(false);
      local.mockClear();
      peer.postMessage(messages[2]);
      expect(local).not.toHaveBeenCalled();
      const { fetchUserProfile } = await import('./user');
      vi.stubGlobal('fetch', async () =>
        Response.json({ user: { sub: 'alice' } }),
      );
      expect(await fetchUserProfile()).toMatchObject({ sub: 'alice' });
    } finally {
      off();
      peer.close();
    }
  });

  it('invalidates a peer that acquired a token between two missing-session reports', async () => {
    vi.stubGlobal('BroadcastChannel', MockBroadcastChannel);
    const { createAccessTokenProvider } = await import('./access-token');
    const provider = createAccessTokenProvider();
    const peer = new MockBroadcastChannel(AUTH_SYNC_CHANNEL_NAME);
    const messages: unknown[] = [];
    peer.onmessage = ({ data }) => messages.push(data);
    const token = {
      accessToken: 'new-session',
      expiresAt: Date.now() / 1000 + 600,
    };
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json(token))
      .mockResolvedValueOnce(
        Response.json({ error: 'ERR_MISSING_SESSION' }, { status: 401 }),
      );
    vi.stubGlobal('fetch', fetch);
    try {
      // The reporting tab never saw the intervening login.
      reportMissingSession();
      reportMissingSession();
      expect(messages).toHaveLength(2);
      resetTrackedUserSubject();
      peer.postMessage(messages[0]);
      await expect(provider.getAccessToken()).resolves.toEqual(token);
      peer.postMessage(messages[1]);
      await expect(provider.getAccessToken()).rejects.toMatchObject({
        rawError: 'ERR_MISSING_SESSION',
      });
      expect(fetch).toHaveBeenCalledTimes(2);
    } finally {
      provider.dispose();
      peer.close();
    }
  });

  it('rearms a second sign-out after a remote missing session and same-user login', async () => {
    vi.stubGlobal('BroadcastChannel', MockBroadcastChannel);
    const { fetchUserProfile } = await import('./user');
    const { createAccessTokenProvider } = await import('./access-token');
    const peer = new MockBroadcastChannel(AUTH_SYNC_CHANNEL_NAME);
    const provider = createAccessTokenProvider();
    const profile = () => Response.json({ user: { sub: 'alice' } });
    let release!: (response: Response) => void;
    const delayed = new Promise<Response>((resolve) => {
      release = resolve;
    });
    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        .mockResolvedValueOnce(profile())
        .mockResolvedValueOnce(profile())
        .mockReturnValueOnce(delayed)
        .mockImplementation(() =>
          Promise.resolve(
            Response.json({ error: 'ERR_MISSING_SESSION' }, { status: 401 }),
          ),
        ),
    );
    try {
      await fetchUserProfile();
      peer.postMessage({
        reason: 'logout',
        pending: false,
        sessionMissing: true,
      });
      expect((await fetchUserProfile())?.sub).toBe('alice');
      const token = provider.getAccessToken();
      expect(await fetchUserProfile()).toBeUndefined();
      release(
        Response.json({
          accessToken: 'old',
          expiresAt: Date.now() / 1000 + 600,
        }),
      );
      await expect(token).rejects.toMatchObject({
        rawError: 'ERR_AUTH_STATE_CHANGED',
      });
      await expect(provider.getAccessToken()).rejects.toMatchObject({
        status: 401,
      });
    } finally {
      peer.close();
      provider.dispose();
    }
  });

  it('clears providers before notifying earlier listeners of a remote switch', async () => {
    vi.stubGlobal('BroadcastChannel', MockBroadcastChannel);
    const { createAccessTokenProvider } = await import('./access-token');
    const peer = new MockBroadcastChannel(AUTH_SYNC_CHANNEL_NAME);
    const expiresAt = Date.now() / 1000 + 600;
    let subject = 'alice';
    vi.stubGlobal('fetch', async () =>
      Response.json({ accessToken: subject, expiresAt }),
    );
    let read: Promise<{ accessToken: string }> | undefined;
    const off = subscribeAuthStateChange(() => {
      read = provider.getAccessToken();
    });
    const provider = createAccessTokenProvider();
    try {
      expect((await provider.getAccessToken()).accessToken).toBe('alice');
      subject = 'bob';
      peer.postMessage({ reason: 'identity-change', subject });
      expect((await read)?.accessToken).toBe('bob');
    } finally {
      off();
      provider.dispose();
      peer.close();
    }
  });

  it('tracks subject transitions and isolates listener errors', () => {
    const events: AuthStateChangeEvent[] = [];
    const unsubBad = subscribeAuthStateChange(() => {
      throw new Error('listener boom');
    });
    const unsubGood = subscribeAuthStateChange((event) => {
      events.push(event);
    });

    trackUserIdentity({ subject: 'user_a' });
    expect(events).toEqual([]);

    trackUserIdentity({ subject: 'user_b' });
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      reason: 'identity-change',
      subject: 'user_b',
    });

    trackUserIdentity(undefined);
    expect(events).toHaveLength(2);
    expect(events[1]).toMatchObject({
      reason: 'logout',
      subject: null,
    });

    unsubBad();
    unsubGood();
  });
});
