import { useQuery, useQueryClient } from '@tanstack/react-query';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { FetchAccessTokenError } from '../errors/client';
import {
  createAccessTokenProvider,
  fetchAccessToken,
  useAccessToken,
} from './access-token';
import {
  notifyAuthStateChange,
  onLogoutFormSubmit,
  resetTrackedUserSubject,
} from './auth-sync';

const queryClientMock = vi.hoisted(() => ({
  cancelQueries: vi.fn(),
  invalidateQueries: vi.fn(),
  removeQueries: vi.fn(),
  resetQueries: vi.fn(),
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

const originalPublicAccessTokenRoute =
  process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE;

describe('fetchAccessToken', () => {
  beforeEach(() => {
    delete process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE;
    vi.mocked(useQuery).mockClear();
    vi.mocked(useQueryClient).mockClear();
    queryClientMock.cancelQueries.mockClear();
    queryClientMock.invalidateQueries.mockClear();
    queryClientMock.removeQueries.mockClear();
    queryClientMock.resetQueries.mockClear();
    queryClientMock.setQueryData.mockClear();
    resetTrackedUserSubject();
  });

  afterEach(() => {
    while (effectCleanups.length > 0) {
      effectCleanups.pop()?.();
    }
    restorePublicAccessTokenRoute();
    vi.unstubAllGlobals();
  });

  it('fetches an access token from the default route', async () => {
    mockFetch({
      ok: true,
      status: 200,
      json: async () => ({
        accessToken: 'access-token',
        expiresAt: 123,
        scope: 'openid',
        type: 'Bearer',
      }),
    });

    await expect(fetchAccessToken()).resolves.toEqual({
      accessToken: 'access-token',
      expiresAt: 123,
      scope: 'openid',
      type: 'Bearer',
    });
    expect(fetch).toHaveBeenCalledWith('/auth/access-token', {
      body: undefined,
      credentials: 'same-origin',
      headers: new Headers(),
      method: undefined,
    });
  });

  it('uses the configured public access-token route by default', async () => {
    process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE = '/api/access-token';
    mockFetch({
      ok: true,
      status: 200,
      json: async () => ({
        accessToken: 'access-token',
        expiresAt: 123,
      }),
    });

    await fetchAccessToken();

    expect(fetch).toHaveBeenCalledWith('/api/access-token', {
      body: undefined,
      credentials: 'same-origin',
      headers: new Headers(),
      method: undefined,
    });
  });

  it('posts refresh and scope options to the access-token route', async () => {
    mockFetch({
      ok: true,
      status: 200,
      json: async () => ({
        accessToken: 'access-token',
        expiresAt: 123,
        scope: 'reports:read',
      }),
    });

    await fetchAccessToken({
      refresh: true,
      refreshBeforeExpiresIn: 120,
      route: '/api/token',
      scopes: ['reports:read'],
    });

    const init = vi.mocked(fetch).mock.calls[0]?.[1] as RequestInit;

    expect(fetch).toHaveBeenCalledWith('/api/token', expect.any(Object));
    expect(init.body).toBe(
      JSON.stringify({
        refresh: true,
        refreshBeforeExpiresIn: 120,
        scopes: ['reports:read'],
      }),
    );
    expect(init.credentials).toBe('same-origin');
    expect(new Headers(init.headers).get('content-type')).toBe(
      'application/json',
    );
    expect(init.method).toBe('POST');
  });

  it('posts the resource to the access-token route', async () => {
    mockFetch(tokenResponse('resource-token'));

    await fetchAccessToken({ resource: RESOURCE_A });

    const init = vi.mocked(fetch).mock.calls[0]?.[1] as RequestInit;
    expect(init.method).toBe('POST');
    expect(init.body).toBe(JSON.stringify({ resource: RESOURCE_A }));
  });

  it('uses different query keys for different resources', () => {
    useAccessToken({ resource: RESOURCE_A });
    useAccessToken({ resource: RESOURCE_B });

    const [first, second] = vi
      .mocked(useQuery)
      .mock.calls.map(
        ([options]) => (options as { queryKey: unknown[] }).queryKey,
      );

    expect(first?.at(-1)).toBe(RESOURCE_A);
    expect(second?.at(-1)).toBe(RESOURCE_B);
    expect(first).not.toEqual(second);
  });

  it('passes the resource to the query function', async () => {
    mockFetch(tokenResponse('resource-token'));

    useAccessToken({ resource: RESOURCE_A });

    const options = vi.mocked(useQuery).mock.calls[0]?.[0] as {
      queryFn: () => Promise<unknown>;
      queryKey: unknown;
    };
    await options.queryFn();

    const init = vi.mocked(fetch).mock.calls[0]?.[1] as RequestInit;
    expect(init.body).toBe(JSON.stringify({ resource: RESOURCE_A }));
  });

  it('throws a typed FetchAccessTokenError with code, status, and message', async () => {
    mockFetch(
      {
        ok: false,
        status: 401,
        json: async () => ({
          error: 'ERR_MISSING_SESSION',
          error_description: 'A session is required.',
        }),
      },
      {
        ok: false,
        status: 401,
        json: async () => ({
          error: 'ERR_MISSING_SESSION',
          error_description: 'A session is required.',
        }),
      },
    );

    await expect(fetchAccessToken()).rejects.toThrow('A session is required.');

    try {
      await fetchAccessToken();
    } catch (error) {
      expect(error).toBeInstanceOf(FetchAccessTokenError);
      expect(error).toBeInstanceOf(Error);
      const fetchError = error as FetchAccessTokenError;
      expect(fetchError.status).toBe(401);
      expect(fetchError.rawError).toBe('ERR_MISSING_SESSION');
      expect(fetchError.code).toBe('ERR_FETCH_ACCESS_TOKEN_FAILED');
    }
  });

  it('throws a typed FetchAccessTokenError with a fallback message when the route returns an unexpected error body', async () => {
    mockFetch(
      {
        ok: false,
        status: 500,
        json: async () => {
          throw new Error('bad json');
        },
      },
      {
        ok: false,
        status: 500,
        json: async () => {
          throw new Error('bad json');
        },
      },
    );

    await expect(fetchAccessToken()).rejects.toThrow(
      'Unable to load an access token (500).',
    );

    try {
      await fetchAccessToken();
    } catch (error) {
      expect(error).toBeInstanceOf(FetchAccessTokenError);
      const fetchError = error as FetchAccessTokenError;
      expect(fetchError.status).toBe(500);
      expect(fetchError.rawError).toBeUndefined();
    }
  });

  it('configures TanStack Query for access-token fetching', async () => {
    mockFetch({
      ok: true,
      status: 200,
      json: async () => ({
        accessToken: 'access-token',
        expiresAt: 123,
      }),
    });

    useAccessToken({
      refresh: true,
      route: '/api/token',
      scopes: ['reports:read'],
      staleTime: 1000,
    });

    const options = vi.mocked(useQuery).mock.calls[0]?.[0] as {
      queryFn: () => Promise<unknown>;
      queryKey: unknown;
      staleTime: number;
    };

    expect(options.queryKey).toEqual([
      'mondo-auth',
      'access-token',
      '/api/token',
      'reports:read',
      true,
      undefined,
      undefined,
    ]);
    expect(options.staleTime).toBe(1000);
    await expect(options.queryFn()).resolves.toEqual({
      accessToken: 'access-token',
      expiresAt: 123,
    });
  });
});

describe('createAccessTokenProvider', () => {
  beforeEach(() => {
    delete process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE;
    vi.mocked(useQuery).mockClear();
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-01-01T00:00:00.000Z'));
  });

  afterEach(() => {
    restorePublicAccessTokenRoute();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('reuses a cached access token while it is fresh', async () => {
    const provider = createAccessTokenProvider();
    mockFetch({
      ok: true,
      status: 200,
      json: async () => ({
        accessToken: 'access-token',
        expiresAt: epoch() + 300,
      }),
    });

    await expect(provider.getAccessToken()).resolves.toEqual({
      accessToken: 'access-token',
      expiresAt: epoch() + 300,
    });
    await expect(provider.getAccessToken()).resolves.toEqual({
      accessToken: 'access-token',
      expiresAt: epoch() + 300,
    });

    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('loads a new token when the cached token is inside the refresh window', async () => {
    const provider = createAccessTokenProvider();
    mockFetch(
      {
        ok: true,
        status: 200,
        json: async () => ({
          accessToken: 'old-token',
          expiresAt: epoch() + 30,
        }),
      },
      {
        ok: true,
        status: 200,
        json: async () => ({
          accessToken: 'new-token',
          expiresAt: epoch() + 300,
        }),
      },
    );

    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'old-token',
    });
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'new-token',
    });

    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('dedupes concurrent cache misses', async () => {
    const provider = createAccessTokenProvider();
    mockFetch({
      ok: true,
      status: 200,
      json: async () => ({
        accessToken: 'access-token',
        expiresAt: epoch() + 300,
      }),
    });

    await expect(
      Promise.all([provider.getAccessToken(), provider.getAccessToken()]),
    ).resolves.toEqual([
      {
        accessToken: 'access-token',
        expiresAt: epoch() + 300,
      },
      {
        accessToken: 'access-token',
        expiresAt: epoch() + 300,
      },
    ]);

    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('bypasses the cached token when refresh is requested', async () => {
    const provider = createAccessTokenProvider();
    mockFetch(
      {
        ok: true,
        status: 200,
        json: async () => ({
          accessToken: 'old-token',
          expiresAt: epoch() + 300,
        }),
      },
      {
        ok: true,
        status: 200,
        json: async () => ({
          accessToken: 'new-token',
          expiresAt: epoch() + 300,
        }),
      },
    );

    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'old-token',
    });
    await expect(
      provider.getAccessToken({ refresh: true }),
    ).resolves.toMatchObject({
      accessToken: 'new-token',
    });
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'new-token',
    });

    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('clears cached tokens', async () => {
    const provider = createAccessTokenProvider({ scopes: ['reports:read'] });
    mockFetch(
      {
        ok: true,
        status: 200,
        json: async () => ({
          accessToken: 'old-token',
          expiresAt: epoch() + 300,
        }),
      },
      {
        ok: true,
        status: 200,
        json: async () => ({
          accessToken: 'new-token',
          expiresAt: epoch() + 300,
        }),
      },
    );

    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'old-token',
    });
    provider.clear({ scopes: ['reports:read'] });
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'new-token',
    });

    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('caches tokens for different resources separately', async () => {
    const provider = createAccessTokenProvider();
    mockFetch(tokenResponse('token-a'), tokenResponse('token-b'));

    await expect(
      provider.getAccessToken({ resource: RESOURCE_A }),
    ).resolves.toMatchObject({ accessToken: 'token-a' });
    await expect(
      provider.getAccessToken({ resource: RESOURCE_B }),
    ).resolves.toMatchObject({ accessToken: 'token-b' });
    await expect(
      provider.getAccessToken({ resource: RESOURCE_A }),
    ).resolves.toMatchObject({ accessToken: 'token-a' });

    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('shares in-flight requests per resource', async () => {
    const provider = createAccessTokenProvider();
    mockFetch(tokenResponse('token-a'), tokenResponse('token-b'));

    const tokens = await Promise.all([
      provider.getAccessToken({ resource: RESOURCE_A }),
      provider.getAccessToken({ resource: RESOURCE_A }),
      provider.getAccessToken({ resource: RESOURCE_B }),
    ]);

    expect(tokens.map((token) => token.accessToken)).toEqual([
      'token-a',
      'token-a',
      'token-b',
    ]);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it('clears only the requested resource', async () => {
    const provider = createAccessTokenProvider();
    mockFetch(
      tokenResponse('token-a'),
      tokenResponse('token-b'),
      tokenResponse('new-token-a'),
    );

    await provider.getAccessToken({ resource: RESOURCE_A });
    await provider.getAccessToken({ resource: RESOURCE_B });
    provider.clear({ resource: RESOURCE_A });

    await expect(
      provider.getAccessToken({ resource: RESOURCE_A }),
    ).resolves.toMatchObject({ accessToken: 'new-token-a' });
    await expect(
      provider.getAccessToken({ resource: RESOURCE_B }),
    ).resolves.toMatchObject({ accessToken: 'token-b' });

    expect(fetch).toHaveBeenCalledTimes(3);
    provider.dispose();
  });

  it('prevents pending token requests from repopulating a cleared cache', async () => {
    let resolveFirst!: (value: unknown) => void;
    const fetchMock = vi
      .fn()
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveFirst = resolve;
          }),
      )
      .mockResolvedValueOnce(tokenResponse('fresh-token-after-clear'));
    vi.stubGlobal('fetch', fetchMock);

    const provider = createAccessTokenProvider();
    const pending = provider.getAccessToken();

    // Clear while the first request is still in flight.
    provider.clearAll();

    // First request resolves late — it must NOT repopulate the cleared cache!
    resolveFirst(tokenResponse('stale-token'));
    await expect(pending).resolves.toMatchObject({
      accessToken: 'stale-token',
    });

    // Next call must fetch a fresh token rather than serving the stale one.
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'fresh-token-after-clear',
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    provider.dispose();
  });

  it('invalidates cached tokens and TanStack Query caches on logout or identity change across tabs', async () => {
    const provider = createAccessTokenProvider();
    mockFetch(tokenResponse('user-a-token'), tokenResponse('user-b-token'));

    useAccessToken();
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'user-a-token',
    });

    notifyAuthStateChange('identity-change', 'user_b');

    expect(queryClientMock.cancelQueries).toHaveBeenCalledWith({
      queryKey: [
        'mondo-auth',
        'access-token',
        '/auth/access-token',
        undefined,
        undefined,
        undefined,
        undefined,
      ],
      exact: true,
    });
    expect(queryClientMock.setQueryData).toHaveBeenCalledWith(
      [
        'mondo-auth',
        'access-token',
        '/auth/access-token',
        undefined,
        undefined,
        undefined,
        undefined,
      ],
      undefined,
    );
    expect(queryClientMock.invalidateQueries).toHaveBeenCalledWith({
      queryKey: [
        'mondo-auth',
        'access-token',
        '/auth/access-token',
        undefined,
        undefined,
        undefined,
        undefined,
      ],
      exact: true,
    });

    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'user-b-token',
    });
    expect(fetch).toHaveBeenCalledTimes(2);

    queryClientMock.cancelQueries.mockClear();
    queryClientMock.setQueryData.mockClear();
    queryClientMock.invalidateQueries.mockClear();

    notifyAuthStateChange('logout', null);
    expect(queryClientMock.cancelQueries).toHaveBeenCalledWith({
      queryKey: [
        'mondo-auth',
        'access-token',
        '/auth/access-token',
        undefined,
        undefined,
        undefined,
        undefined,
      ],
      exact: true,
    });
    expect(queryClientMock.setQueryData).toHaveBeenCalledWith(
      [
        'mondo-auth',
        'access-token',
        '/auth/access-token',
        undefined,
        undefined,
        undefined,
        undefined,
      ],
      undefined,
    );
    expect(queryClientMock.invalidateQueries).not.toHaveBeenCalled();

    provider.dispose();
  });

  it('rejects obsolete user A token responses (200 and 401) after switching to user B without touching user B cache', async () => {
    let resolveUserA200!: (value: unknown) => void;
    let resolveUserA401!: (value: unknown) => void;
    const fetchMock = vi
      .fn()
      // 1. User A request (delayed 200)
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveUserA200 = resolve;
          }),
      )
      // 2. User B request (succeeds immediately)
      .mockResolvedValueOnce(tokenResponse('user-b-token'))
      // 3. User B request for a second scenario (delayed 401 from old user B before switch to C)
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveUserA401 = resolve;
          }),
      )
      // 4. User C request (succeeds immediately)
      .mockResolvedValueOnce(tokenResponse('user-c-token'));
    vi.stubGlobal('fetch', fetchMock);

    const provider = createAccessTokenProvider();

    // Scenario 1: A's delayed 200 settles after switching to B.
    const pendingUserA = provider.getAccessToken();
    notifyAuthStateChange('identity-change', 'user_b');

    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'user-b-token',
    });

    resolveUserA200(tokenResponse('stale-user-a-token'));
    await expect(pendingUserA).rejects.toMatchObject({
      rawError: 'ERR_AUTH_STATE_CHANGED',
    });

    // B's cached token is still served with no extra fetch.
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'user-b-token',
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);

    // Scenario 2: B's delayed 401 ERR_MISSING_SESSION settles after switching to C.
    const pendingUserB = provider.getAccessToken({ refresh: true });
    notifyAuthStateChange('identity-change', 'user_c');

    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'user-c-token',
    });

    resolveUserA401({
      ok: false,
      status: 401,
      json: async () => ({
        error: 'ERR_MISSING_SESSION',
        error_description: 'A session is required.',
      }),
    });
    await expect(pendingUserB).rejects.toMatchObject({
      rawError: 'ERR_AUTH_STATE_CHANGED',
    });

    // C's cached token must NOT have been cleared by B's late 401!
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'user-c-token',
    });
    expect(fetchMock).toHaveBeenCalledTimes(4);
    provider.dispose();
  });

  it('lets the first token request after the logout timeout use and cache its actual 200 or 401 response', async () => {
    const provider = createAccessTokenProvider();

    // Case 1: 200 token response after pending logout expires.
    onLogoutFormSubmit();
    vi.advanceTimersByTime(10_001);

    mockFetch(tokenResponse('post-timeout-token'));
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'post-timeout-token',
    });
    // Cached cleanly on the first call with no extra fetch.
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'post-timeout-token',
    });
    expect(fetch).toHaveBeenCalledTimes(1);

    // Case 2: 401 ERR_MISSING_SESSION after pending logout expires.
    onLogoutFormSubmit();
    vi.advanceTimersByTime(10_001);

    mockFetch({
      ok: false,
      status: 401,
      json: async () => ({
        error: 'ERR_MISSING_SESSION',
        error_description: 'A session is required.',
      }),
    });
    await expect(fetchAccessToken()).rejects.toMatchObject({
      status: 401,
      rawError: 'ERR_MISSING_SESSION',
    });

    provider.dispose();
  });

  it('isolates per-caller AbortSignal so one caller aborting does not abort concurrent waiters', async () => {
    let resolveToken!: (value: unknown) => void;
    const fetchMock = vi.fn(
      () =>
        new Promise((resolve) => {
          resolveToken = resolve;
        }),
    );
    vi.stubGlobal('fetch', fetchMock);

    const provider = createAccessTokenProvider();
    const acA = new AbortController();
    const acB = new AbortController();

    const callerA = provider.getAccessToken({
      request: { signal: acA.signal },
    });
    const callerB = provider.getAccessToken({
      request: { signal: acB.signal },
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);

    acA.abort(new Error('caller-a-cancelled'));
    await expect(callerA).rejects.toThrow('caller-a-cancelled');

    resolveToken(tokenResponse('shared-token-for-b'));
    await expect(callerB).resolves.toMatchObject({
      accessToken: 'shared-token-for-b',
    });
    provider.dispose();
  });

  it('starts a fresh fetch immediately when a new caller runs right after the sole waiter aborts', async () => {
    const fetchMock = vi
      .fn()
      .mockImplementationOnce(
        (_url: unknown, init?: RequestInit) =>
          new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              reject(init.signal?.reason ?? new Error('aborted'));
            });
          }),
      )
      .mockResolvedValueOnce(tokenResponse('fresh-after-abort'));
    vi.stubGlobal('fetch', fetchMock);

    const provider = createAccessTokenProvider();
    const ac1 = new AbortController();

    const caller1 = provider.getAccessToken({
      request: { signal: ac1.signal },
    });
    // Abort caller1 and synchronously call getAccessToken() on the same tick.
    ac1.abort(new Error('caller-1-aborted'));
    const caller2 = provider.getAccessToken();

    await expect(caller1).rejects.toThrow('caller-1-aborted');
    await expect(caller2).resolves.toMatchObject({
      accessToken: 'fresh-after-abort',
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    provider.dispose();
  });
});

const RESOURCE_A = 'https://api.example.com/workspaces/tenant_a';
const RESOURCE_B = 'https://api.example.com/workspaces/tenant_b';

function tokenResponse(accessToken: string) {
  return {
    ok: true,
    status: 200,
    json: async () => ({
      accessToken,
      expiresAt: epoch() + 300,
    }),
  };
}

function mockFetch(
  ...responses: Array<Partial<Response> & { json: () => Promise<any> }>
) {
  const fetchMock = vi.fn();

  for (const response of responses) {
    fetchMock.mockResolvedValueOnce(response);
  }

  vi.stubGlobal('fetch', fetchMock);
}

function epoch() {
  return Math.floor(Date.now() / 1000);
}

function restorePublicAccessTokenRoute() {
  if (originalPublicAccessTokenRoute === undefined) {
    delete process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE;
    return;
  }

  process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE = originalPublicAccessTokenRoute;
}
