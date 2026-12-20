import {
  QueryClient,
  QueryObserver,
  type QueryObserverOptions,
} from '@tanstack/react-query';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AccessTokenResult } from '../oauth/access-token';
import type { UserProfile } from '../session/types';

const harness = vi.hoisted(() => ({
  queryClient: null as QueryClient | null,
  cleanups: [] as Array<() => void>,
  lastQueryOptions: null as unknown,
}));

vi.mock('react', () => ({
  useEffect: (effect: () => undefined | (() => void)) => {
    const cleanup = effect();
    if (typeof cleanup === 'function') {
      harness.cleanups.push(cleanup);
    }
  },
}));

vi.mock('@tanstack/react-query', async (load) => {
  const actual = await load<typeof import('@tanstack/react-query')>();
  return {
    ...actual,
    useQueryClient: () => {
      if (!harness.queryClient) {
        throw new Error('Test QueryClient not initialized');
      }
      return harness.queryClient;
    },
    useQuery: (options: unknown) => {
      harness.lastQueryOptions = options;
      return options;
    },
  };
});

const { createAccessTokenProvider, useAccessToken } = await import(
  './access-token'
);
const {
  AUTH_SYNC_CHANNEL_NAME,
  notifyAuthStateChange,
  onLogoutFormSubmit,
  resetTrackedUserSubject,
  subscribeAuthStateChange,
} = await import('./auth-sync');
const { useUserProfile } = await import('./user');

describe('real TanStack Query v5 integration for auth hooks', () => {
  let queryClient: QueryClient;

  beforeEach(() => {
    resetTrackedUserSubject();
    queryClient = new QueryClient({
      defaultOptions: {
        queries: {
          retry: false,
          gcTime: Number.POSITIVE_INFINITY,
        },
      },
    });
    harness.queryClient = queryClient;
    harness.lastQueryOptions = null;
  });

  afterEach(() => {
    while (harness.cleanups.length > 0) {
      harness.cleanups.pop()?.();
    }
    queryClient.clear();
    harness.queryClient = null;
    vi.unstubAllGlobals();
  });

  it('clears the previous profile immediately on logout and handles the subsequent 401 refetch cleanly', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          user: { tnt: 't1', sub: 'user_1', email: 'alice@example.com' },
        }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({ error: 'SessionNotFound' }),
      });
    vi.stubGlobal('fetch', fetchMock);

    useUserProfile();
    const options = harness.lastQueryOptions as QueryObserverOptions<
      UserProfile<Record<string, unknown>> | null,
      Error,
      UserProfile<Record<string, unknown>> | undefined
    >;
    const observer = new QueryObserver(queryClient, options);
    const unsubscribe = observer.subscribe(() => {});

    // Wait for initial signed-in fetch
    await vi.waitFor(() => {
      expect(observer.getCurrentResult().data).toEqual({
        tnt: 't1',
        sub: 'user_1',
        email: 'alice@example.com',
      });
    });

    // Logout must immediately clear the cached profile (even before refetch settles)
    notifyAuthStateChange('logout', null);
    expect(observer.getCurrentResult().data).toBeUndefined();

    // Subsequent 401 refetch resolves to `null` internally -> `undefined` externally with no Query v5 error
    await vi.waitFor(() => {
      expect(fetchMock).toHaveBeenCalledTimes(2);
      const current = observer.getCurrentResult();
      expect(current.fetchStatus).toBe('idle');
      expect(current.status).toBe('success');
      expect(current.error).toBeNull();
      expect(current.data).toBeUndefined();
    });

    unsubscribe();
  });

  it('resets mounted token queries (including custom queryKey) on logout and account change without parent rerender, even alongside useUserProfile', async () => {
    const now = Math.floor(Date.now() / 1000);
    let resolveRefetch!: (value: unknown) => void;

    let activeUser = 'user_1';
    const fetchMock = vi.fn((url: string) => {
      if (url === '/auth/session') {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({ user: { tnt: 't1', sub: activeUser } }),
        });
      }
      if (
        fetchMock.mock.calls.filter(([u]) => u === '/auth/access-token')
          .length === 1
      ) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            accessToken: 'token-user-1',
            expiresAt: now + 300,
          }),
        });
      }
      return new Promise((resolve) => {
        resolveRefetch = resolve;
      });
    });
    vi.stubGlobal('fetch', fetchMock);

    // Mount profile listener FIRST to verify it does not detach the active token observer.
    useUserProfile();
    const profileObserver = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        UserProfile<Record<string, unknown>> | null,
        Error,
        UserProfile<Record<string, unknown>> | undefined
      >,
    );
    const unsubProfile = profileObserver.subscribe(() => {});

    // Mount access-token hook with a CUSTOM queryKey.
    const customKey = ['custom-app', 'api-token'] as const;
    useAccessToken({ queryKey: customKey });
    const tokenObserver = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsubToken = tokenObserver.subscribe(() => {});

    await vi.waitFor(() => {
      expect(tokenObserver.getCurrentResult().data?.accessToken).toBe(
        'token-user-1',
      );
    });

    // Trigger identity change without rerendering any parent component.
    activeUser = 'user_2';
    notifyAuthStateChange('identity-change', 'user_2');

    // Mounted observer immediately drops the previous token and starts refetching.
    expect(tokenObserver.getCurrentResult().data).toBeUndefined();
    await vi.waitFor(() => {
      expect(
        fetchMock.mock.calls.filter(([u]) => u === '/auth/access-token'),
      ).toHaveLength(2);
    });

    resolveRefetch({
      ok: true,
      status: 200,
      json: async () => ({
        accessToken: 'token-user-2',
        expiresAt: now + 300,
      }),
    });

    await vi.waitFor(() => {
      expect(tokenObserver.getCurrentResult().data?.accessToken).toBe(
        'token-user-2',
      );
    });

    unsubToken();
    unsubProfile();
  });

  it('invalidates token-only clients on terminal 401 ERR_MISSING_SESSION and deduplicates repeated notifications', async () => {
    const now = Math.floor(Date.now() / 1000);
    const fetchMock = vi
      .fn()
      // Scope A succeeds
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ accessToken: 'token-a', expiresAt: now + 300 }),
      })
      // Scope B returns terminal 401 ERR_MISSING_SESSION
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({
          error: 'ERR_MISSING_SESSION',
          error_description: 'A session is required.',
        }),
      })
      // Scope A must now hit the server again (and also gets 401 -> deduplicated notification)
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({
          error: 'ERR_MISSING_SESSION',
          error_description: 'A session is required.',
        }),
      });
    vi.stubGlobal('fetch', fetchMock);

    const logoutEvents: string[] = [];
    const unsubscribe = subscribeAuthStateChange((event) => {
      logoutEvents.push(event.reason);
    });

    const provider = createAccessTokenProvider();

    // Never call fetchUserProfile — token-only client!
    await expect(
      provider.getAccessToken({ scopes: ['scope:a'] }),
    ).resolves.toMatchObject({ accessToken: 'token-a' });

    await expect(
      provider.getAccessToken({ scopes: ['scope:b'] }),
    ).rejects.toThrow('A session is required.');

    // Cached token for scope:a MUST have been evicted.
    await expect(
      provider.getAccessToken({ scopes: ['scope:a'] }),
    ).rejects.toThrow('A session is required.');

    expect(fetchMock).toHaveBeenCalledTimes(3);
    // Repeated terminal 401s deduplicate to a single logout broadcast.
    expect(logoutEvents).toEqual(['logout']);

    provider.dispose();
    unsubscribe();
  });

  it('clears another tab token cache when a logout form submits via onLogoutFormSubmit', async () => {
    const now = Math.floor(Date.now() / 1000);
    const channels: Array<{
      name: string;
      onmessage: ((event: MessageEvent<unknown>) => void) | null;
      closed: boolean;
    }> = [];

    class CrossTabChannel {
      onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
      closed = false;
      constructor(readonly name: string) {
        channels.push(this);
      }
      postMessage(data: unknown) {
        for (const peer of channels) {
          if (peer !== this && !peer.closed && peer.name === this.name) {
            peer.onmessage?.({ data } as MessageEvent<unknown>);
          }
        }
      }
      close() {
        this.closed = true;
      }
    }

    vi.stubGlobal('BroadcastChannel', CrossTabChannel);

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ accessToken: 'tab1-token', expiresAt: now + 300 }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({ error: 'ERR_MISSING_SESSION' }),
      });
    vi.stubGlobal('fetch', fetchMock);

    // Tab 1 holds an imperative access-token provider with a cached token.
    const tab1Provider = createAccessTokenProvider();
    await expect(tab1Provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'tab1-token',
    });

    // Tab 2 runs in a fresh module context (simulated by a separate BroadcastChannel peer
    // invoking the logout form's onSubmit handler without manually injecting events).
    const tab2Channel = new CrossTabChannel(AUTH_SYNC_CHANNEL_NAME);
    // Simulate form submission in Tab 2 calling onLogoutFormSubmit (which broadcasts on the channel).
    // Disconnect Tab 1's local channel delivery by having Tab 2's channel relay the real payload:
    let capturedPayload: unknown;
    const origPost = CrossTabChannel.prototype.postMessage;
    const spy = vi
      .spyOn(CrossTabChannel.prototype, 'postMessage')
      .mockImplementation(function (this: CrossTabChannel, data: unknown) {
        capturedPayload = data;
        return origPost.call(this, data);
      });

    onLogoutFormSubmit();
    expect(capturedPayload).toMatchObject({ reason: 'logout', subject: null });
    spy.mockRestore();

    // Verify Tab 1's provider evicted its cached token and must hit the server again.
    await expect(tab1Provider.getAccessToken()).rejects.toThrow();
    expect(fetchMock).toHaveBeenCalledTimes(2);

    tab2Channel.close();
    tab1Provider.dispose();
  });
});
