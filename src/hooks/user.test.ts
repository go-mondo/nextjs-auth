import { useQuery, useQueryClient } from '@tanstack/react-query';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createAccessTokenProvider } from './access-token';
import { notifyAuthStateChange, resetTrackedUserSubject } from './auth-sync';
import { fetchUserProfile, useUserProfile } from './user';

const queryClientMock = vi.hoisted(() => ({
  cancelQueries: vi.fn(),
  invalidateQueries: vi.fn(),
  removeQueries: vi.fn(),
  setQueryData: vi.fn(),
}));

const effectCleanups = vi.hoisted(() => [] as Array<() => void>);

vi.mock('react', () => ({
  useCallback: (fn: unknown) => fn,
  useRef: (current: unknown) => ({ current }),
  useSyncExternalStore: (_subscribe: unknown, read: () => unknown) => read(),
  useEffect: (fn: () => undefined | (() => void)) => {
    const cleanup = fn();
    if (typeof cleanup === 'function') {
      effectCleanups.push(cleanup);
    }
  },
}));

vi.mock('@tanstack/react-query', () => ({
  useQueryErrorResetBoundary: () => ({ isReset: () => false }),
  useQuery: vi.fn((options: unknown) => options),
  useQueryClient: vi.fn(() => queryClientMock),
}));

const originalPublicSessionRoute = process.env.NEXT_PUBLIC_SESSION_ROUTE;

describe('fetchUserProfile', () => {
  beforeEach(() => {
    delete process.env.NEXT_PUBLIC_SESSION_ROUTE;
    vi.mocked(useQuery).mockClear();
    vi.mocked(useQueryClient).mockClear();
    queryClientMock.cancelQueries.mockClear();
    queryClientMock.invalidateQueries.mockClear();
    queryClientMock.removeQueries.mockClear();
    queryClientMock.setQueryData.mockClear();
    resetTrackedUserSubject();
  });

  afterEach(() => {
    while (effectCleanups.length > 0) {
      effectCleanups.pop()?.();
    }
    restorePublicSessionRoute();
    vi.unstubAllGlobals();
  });

  it('returns the user from a session response', async () => {
    mockFetch({
      ok: true,
      status: 200,
      json: async () => ({
        user: {
          tnt: 'tenant',
          sub: 'user_123',
          email: 'user@example.com',
        },
      }),
    });

    await expect(fetchUserProfile()).resolves.toEqual({
      tnt: 'tenant',
      sub: 'user_123',
      email: 'user@example.com',
    });
    expect(fetch).toHaveBeenCalledWith('/auth/session', {
      credentials: 'same-origin',
    });
  });

  it('returns a transformed user response directly', async () => {
    mockFetch({
      ok: true,
      status: 200,
      json: async () => ({
        tnt: 'tenant',
        sub: 'user_123',
      }),
    });

    await expect(fetchUserProfile()).resolves.toEqual({
      tnt: 'tenant',
      sub: 'user_123',
    });
  });

  it('returns undefined when the session response has no user', async () => {
    mockFetch({
      ok: true,
      status: 200,
      json: async () => ({
        user: null,
      }),
    });

    await expect(fetchUserProfile()).resolves.toBeUndefined();
  });

  it('returns undefined when no session exists', async () => {
    mockFetch({
      ok: false,
      status: 401,
      json: async () => ({
        error: 'SessionNotFound',
      }),
    });

    await expect(fetchUserProfile()).resolves.toBeUndefined();
  });

  it('returns undefined when access to the session is forbidden', async () => {
    mockFetch({
      ok: false,
      status: 403,
      json: async () => ({
        error: 'Forbidden',
      }),
    });

    await expect(fetchUserProfile()).resolves.toBeUndefined();
  });

  it('uses the configured public session route by default', async () => {
    process.env.NEXT_PUBLIC_SESSION_ROUTE = '/api/session';
    mockFetch({
      ok: true,
      status: 200,
      json: async () => ({
        user: {
          tnt: 'tenant',
        },
      }),
    });

    await fetchUserProfile();

    expect(fetch).toHaveBeenCalledWith('/api/session', {
      credentials: 'same-origin',
    });
  });

  it('throws for unexpected failures', async () => {
    mockFetch({
      ok: false,
      status: 500,
      json: async () => ({}),
    });

    await expect(fetchUserProfile()).rejects.toThrow(
      'Unable to load the current user (500).',
    );
  });

  it('supports custom routes and request options', async () => {
    mockFetch({
      ok: true,
      status: 200,
      json: async () => ({
        user: {
          tnt: 'tenant',
        },
      }),
    });

    await fetchUserProfile({
      request: {
        headers: {
          accept: 'application/json',
        },
      },
      route: '/api/me',
    });

    expect(fetch).toHaveBeenCalledWith('/api/me', {
      credentials: 'same-origin',
      headers: {
        accept: 'application/json',
      },
    });
  });

  it('configures TanStack Query for the user profile endpoint', async () => {
    mockFetch({
      ok: true,
      status: 200,
      json: async () => ({
        user: {
          tnt: 'tenant',
        },
      }),
    });

    useUserProfile({
      queryKey: ['custom-user-profile'],
      request: {
        headers: {
          accept: 'application/json',
        },
      },
      route: '/api/me',
      staleTime: 1000,
    });

    const options = vi.mocked(useQuery).mock.calls[0]?.[0] as {
      queryFn: () => Promise<unknown>;
      queryKey: unknown;
      staleTime: number;
    };

    expect(options.queryKey).toEqual(['custom-user-profile']);
    expect(options.staleTime).toBe(1000);
    await expect(options.queryFn()).resolves.toEqual({
      tnt: 'tenant',
    });
    expect(fetch).toHaveBeenCalledWith('/api/me', {
      credentials: 'same-origin',
      headers: {
        accept: 'application/json',
      },
    });
  });

  it('invalidates cached tokens and profile data when user identity changes or logs out', async () => {
    const provider = createAccessTokenProvider();
    const fetchMock = vi
      .fn()
      // Initial profile fetch for user_1
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ user: { tnt: 't', sub: 'user_1' } }),
      })
      // Token fetch for user_1
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          accessToken: 'token-1',
          expiresAt: Math.floor(Date.now() / 1000) + 300,
        }),
      })
      // Profile fetch now returns user_2 (account switched in another tab)
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ user: { tnt: 't', sub: 'user_2' } }),
      })
      // Next token fetch must hit server for user_2
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          accessToken: 'token-2',
          expiresAt: Math.floor(Date.now() / 1000) + 300,
        }),
      });
    vi.stubGlobal('fetch', fetchMock);

    useUserProfile();
    await fetchUserProfile();
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'token-1',
    });

    await fetchUserProfile();
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'token-2',
    });

    // Identity change (user_1 -> user_2) cancels, clears, and invalidates profile.
    expect(queryClientMock.cancelQueries).toHaveBeenCalledWith({
      queryKey: ['mondo-auth', 'user-profile', '/auth/session'],
      exact: true,
    });
    expect(queryClientMock.setQueryData).toHaveBeenCalledWith(
      ['mondo-auth', 'user-profile', '/auth/session'],
      null,
    );
    expect(queryClientMock.invalidateQueries).toHaveBeenCalledWith({
      queryKey: ['mondo-auth', 'user-profile', '/auth/session'],
      exact: true,
    });

    queryClientMock.cancelQueries.mockClear();
    queryClientMock.setQueryData.mockClear();
    queryClientMock.invalidateQueries.mockClear();

    // Logout cancels and clears profile WITHOUT triggering a refetch.
    notifyAuthStateChange('logout', null);
    expect(queryClientMock.cancelQueries).toHaveBeenCalledWith({
      queryKey: ['mondo-auth', 'user-profile', '/auth/session'],
      exact: true,
    });
    expect(queryClientMock.setQueryData).toHaveBeenCalledWith(
      ['mondo-auth', 'user-profile', '/auth/session'],
      null,
    );
    expect(queryClientMock.invalidateQueries).not.toHaveBeenCalled();
    provider.dispose();
  });

  it('does not trigger logout when a valid 200 profile projection omits sub after a signed-in user', async () => {
    const events: string[] = [];
    const { subscribeAuthStateChange } = await import('./auth-sync');
    const unsub = subscribeAuthStateChange((e) => events.push(e.reason));
    try {
      const fetchMock = vi
        .fn()
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: async () => ({ user: { sub: 'alice', tnt: 'tenant' } }),
        })
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: async () => ({ user: { tnt: 'tenant', name: 'Alice' } }),
        });
      vi.stubGlobal('fetch', fetchMock);

      await expect(fetchUserProfile()).resolves.toEqual({
        sub: 'alice',
        tnt: 'tenant',
      });
      await expect(fetchUserProfile({ route: '/api/me' })).resolves.toEqual({
        tnt: 'tenant',
        name: 'Alice',
      });
      expect(events).toEqual([]);
    } finally {
      unsub();
    }
  });

  it('reports missing session when 200 { user: null } arrives after pending logout expires', async () => {
    vi.useFakeTimers();
    const events: string[] = [];
    const { onLogoutFormSubmit, subscribeAuthStateChange } = await import(
      './auth-sync'
    );
    const unsub = subscribeAuthStateChange((e) => events.push(e.reason));
    try {
      const fetchMock = vi
        .fn()
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: async () => ({ user: { sub: 'alice', tnt: 'tenant' } }),
        })
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: async () => ({ user: null }),
        });
      vi.stubGlobal('fetch', fetchMock);

      await expect(fetchUserProfile()).resolves.toEqual({
        sub: 'alice',
        tnt: 'tenant',
      });

      onLogoutFormSubmit();
      events.length = 0;
      vi.advanceTimersByTime(10_001);

      await expect(fetchUserProfile()).resolves.toBeUndefined();
      expect(events).toEqual(['logout']);
    } finally {
      unsub();
      vi.useRealTimers();
    }
  });
});

function mockFetch(response: Partial<Response> & { json: () => Promise<any> }) {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response));
}

function restorePublicSessionRoute() {
  if (originalPublicSessionRoute === undefined) {
    delete process.env.NEXT_PUBLIC_SESSION_ROUTE;
    return;
  }

  process.env.NEXT_PUBLIC_SESSION_ROUTE = originalPublicSessionRoute;
}
