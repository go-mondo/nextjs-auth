import { createRequire } from 'node:module';
import { Readable } from 'node:stream';
import {
  dehydrate,
  hydrate,
  keepPreviousData,
  QueryClient,
  QueryObserver,
  type QueryObserverOptions,
} from '@tanstack/react-query';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { FetchAccessTokenError } from '../errors/client';
import type { AccessTokenResult } from '../oauth/access-token';
import type { UserProfile } from '../session/types';

const harness = vi.hoisted(() => ({
  queryClient: null as QueryClient | null,
  cleanups: [] as Array<() => void>,
  lastQueryOptions: null as unknown,
}));

vi.mock('react', () => ({
  useCallback: (fn: unknown) => fn,
  useRef: (current: unknown) => ({ current }),
  useSyncExternalStore: (_subscribe: unknown, read: () => unknown) => read(),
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
    useQueryErrorResetBoundary: () => ({ isReset: () => false }),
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

const { createAccessTokenProvider, fetchAccessToken, useAccessToken } =
  await import('./access-token');
const {
  AUTH_SYNC_CHANNEL_NAME,
  AUTH_SYNC_STORAGE_KEY,
  notifyAuthStateChange,
  onLogoutFormSubmit,
  resetTrackedUserSubject,
  subscribeAuthStateChange,
} = await import('./auth-sync');
const { fetchUserProfile, useUserProfile } = await import('./user');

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

  function unmountHooks() {
    while (harness.cleanups.length > 0) {
      harness.cleanups.pop()?.();
    }
  }

  afterEach(() => {
    unmountHooks();
    queryClient.clear();
    harness.queryClient = null;
    vi.unstubAllGlobals();
  });

  function observerForLastHook() {
    return new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions,
    );
  }

  const alice = { sub: 'alice', tnt: 'a' };
  const aliceToken = {
    accessToken: 'alice-a',
    expiresAt: Math.floor(Date.now() / 1000) + 600,
  };

  it.each(['profile', 'token'] as const)(
    'ignores a cancelled %s response even if body parsing finishes after the next refetch',
    async (kind) => {
      const caller = new AbortController();
      const request = { signal: caller.signal };
      useUserProfile({ initialData: alice, enabled: false, request });
      const profile = observerForLastHook();
      useAccessToken({ initialData: aliceToken, enabled: false, request });
      const observer = kind === 'profile' ? profile : observerForLastHook();
      const stop = observer.subscribe(() => {});
      const events = vi.fn();
      const off = subscribeAuthStateChange(events);
      let release!: (value: unknown) => void;
      const body = new Promise((resolve) => {
        release = resolve;
      });
      const json = vi.fn(() => body);
      const fresh =
        kind === 'profile'
          ? { ...alice, name: 'new' }
          : { ...aliceToken, accessToken: 'new' };
      const fetch = vi
        .fn()
        .mockResolvedValueOnce({
          ok: kind === 'profile',
          status: kind === 'profile' ? 200 : 401,
          json,
        })
        .mockResolvedValueOnce(Response.json(fresh));
      vi.stubGlobal('fetch', fetch);
      try {
        const first = observer.refetch();
        await vi.waitFor(() => expect(json).toHaveBeenCalled());
        await observer.refetch();
        const signal = fetch.mock.calls[0]?.[1]?.signal;
        release(
          kind === 'profile'
            ? { user: { sub: 'bob' } }
            : { error: 'ERR_MISSING_SESSION' },
        );
        await first;
        await new Promise((resolve) => setTimeout(resolve, 0));
        expect(observer.getCurrentResult().data).toEqual(fresh);
        expect(events).not.toHaveBeenCalled();
        expect(signal.aborted).toBe(true);
        expect(caller.signal.aborted).toBe(false);
      } finally {
        off();
        stop();
      }
    },
  );

  it.each(['profile', 'token'] as const)(
    'honors caller cancellation before a late %s response can invalidate the session',
    async (kind) => {
      const caller = new AbortController();
      const request = { signal: caller.signal };
      useUserProfile({ initialData: alice, enabled: false, request });
      const profile = observerForLastHook();
      useAccessToken({ initialData: aliceToken, enabled: false, request });
      const observer = kind === 'profile' ? profile : observerForLastHook();
      const stop = observer.subscribe(() => {});
      const events = vi.fn();
      const off = subscribeAuthStateChange(events);
      const fetch = vi.fn(async () =>
        Response.json({ error: 'ERR_MISSING_SESSION' }, { status: 401 }),
      );
      vi.stubGlobal('fetch', fetch);
      try {
        const first = observer.refetch();
        caller.abort();
        const result = await first;
        expect(events).not.toHaveBeenCalled();
        expect(result.error).toBe(caller.signal.reason);
        expect(result.data).toEqual(kind === 'profile' ? alice : aliceToken);
      } finally {
        off();
        stop();
      }
    },
  );

  it.each(['logout', 'clear', 'identity-change'] as const)(
    'ignores stale profile hydration before identity tracking on first mount after %s',
    async (reason) => {
      notifyAuthStateChange(
        reason,
        reason === 'identity-change' ? 'bob' : null,
        undefined,
        { pending: false, sessionMissing: true },
      );
      const key = ['late-profile'];
      const bob = { sub: 'bob', tnt: 'b' };
      const fresh = { ...aliceToken, accessToken: 'bob' };
      useUserProfile({ queryKey: key, enabled: false });
      const profile = observerForLastHook();
      useAccessToken({ enabled: false });
      const token = observerForLastHook();
      const stopProfile = profile.subscribe(() => {});
      const stopToken = token.subscribe(() => {});
      const server = new QueryClient();
      const listener = vi.fn();
      const off = subscribeAuthStateChange(listener);
      let resolve!: (response: Response) => void;
      const promise = new Promise<Response>((done) => {
        resolve = done;
      });
      let signal: AbortSignal | undefined;
      try {
        vi.stubGlobal(
          'fetch',
          vi
            .fn()
            .mockResolvedValueOnce(Response.json({ user: bob }))
            .mockResolvedValueOnce(Response.json(fresh))
            .mockImplementationOnce((_url, init) => {
              signal = init.signal;
              return promise;
            }),
        );
        await profile.refetch();
        await token.refetch();
        const pending = profile.refetch();
        server.setQueryData(key, alice, { updatedAt: Date.now() + 1000 });
        hydrate(queryClient, dehydrate(server));
        const updated = { ...bob, name: 'Updated' };
        resolve(Response.json({ user: updated }));
        await pending;
        expect(listener).not.toHaveBeenCalled();
        expect(signal?.aborted).toBe(false);
        expect(profile.getCurrentResult().data).toEqual(updated);
        expect(token.getCurrentResult().data).toEqual(fresh);
      } finally {
        off();
        stopProfile();
        stopToken();
        server.clear();
      }
    },
  );

  it.each(['logout', 'clear', 'identity-change'] as const)(
    'suppresses an imperative profile when a switch listener triggers %s',
    async (reason) => {
      vi.stubGlobal(
        'fetch',
        vi
          .fn()
          .mockResolvedValueOnce(Response.json({ user: alice }))
          .mockResolvedValueOnce(Response.json({ user: { sub: 'bob' } })),
      );
      expect(await fetchUserProfile()).toEqual(alice);
      const off = subscribeAuthStateChange((event) => {
        if (event.subject === 'bob')
          notifyAuthStateChange(
            reason,
            reason === 'identity-change' ? 'carol' : null,
          );
      });
      try {
        expect(await fetchUserProfile()).toBeUndefined();
      } finally {
        off();
      }
    },
  );

  it.each(['fetch', 'hydrate', 'setQueryData'] as const)(
    'clears tokens before observers see a tenant switch from %s, including projected roles',
    async (source) => {
      const queryKey = ['profile'];
      const tokenKey = ['token'];
      const incoming = { ...alice, tnt: 'b', role: 'member' };
      useUserProfile({
        queryKey,
        initialData: { ...alice, role: 'admin' },
        enabled: false,
        select: (user) => user && { id: user.sub, role: user.role },
        structuralSharing: (previous, next) => previous ?? next,
      });
      const profile = observerForLastHook();
      useAccessToken({
        queryKey: tokenKey,
        initialData: aliceToken,
        enabled: false,
      });
      const token = observerForLastHook();
      const stopToken = token.subscribe(() => {});
      const reads: unknown[] = [];
      const stop = profile.subscribe(({ data }) => {
        if ((data as { role?: string } | undefined)?.role === 'member')
          reads.push(token.getCurrentResult().data);
      });
      const cacheReads: unknown[] = [];
      const off = queryClient.getQueryCache().subscribe(({ query }) => {
        if (
          query === profile.getCurrentQuery() &&
          (query.state.data as typeof alice)?.tnt === 'b'
        )
          cacheReads.push(queryClient.getQueryData(tokenKey));
      });
      const server = new QueryClient();
      try {
        if (source === 'fetch') {
          vi.stubGlobal('fetch', async () => Response.json({ user: incoming }));
          await profile.refetch();
        } else if (source === 'hydrate') {
          server.setQueryData(queryKey, incoming, {
            updatedAt: Date.now() + 1000,
          });
          hydrate(queryClient, dehydrate(server));
        } else {
          queryClient.setQueryData(queryKey, incoming);
        }
        expect(profile.getCurrentQuery().state.data).toEqual(incoming);
        expect(profile.getCurrentResult().data).toEqual({
          id: alice.sub,
          role: 'member',
        });
        expect(cacheReads.length).toBeGreaterThan(0);
        expect(cacheReads.every((value) => value === undefined)).toBe(true);
        expect(reads.length).toBeGreaterThan(0);
        expect(reads.every((value) => value === undefined)).toBe(true);
      } finally {
        off();
        stop();
        stopToken();
        server.clear();
      }
    },
  );

  it.each(['fetch', 'hydrate'] as const)(
    'honors logout when notified of a %s identity change',
    async (source) => {
      const queryKey = ['profile'];
      useUserProfile({
        queryKey,
        enabled: false,
        initialData: alice,
        select: (user) => user?.sub,
      });
      const profile = observerForLastHook();
      let cleared = false;
      const stop = profile.subscribe(({ data }) => {
        if (data === 'bob' && !cleared) {
          cleared = true;
          onLogoutFormSubmit();
        }
      });
      const server = new QueryClient();
      try {
        const incoming = { sub: 'bob', tnt: 'b' };
        if (source === 'fetch') {
          vi.stubGlobal('fetch', async () => Response.json({ user: incoming }));
          await profile.refetch();
        } else {
          server.setQueryData(queryKey, incoming, {
            updatedAt: Date.now() + 1000,
          });
          hydrate(queryClient, dehydrate(server));
        }
        expect(cleared).toBe(true);
        expect(profile.getCurrentResult().data).toBeUndefined();
        expect(queryClient.getQueryData(queryKey)).toBeNull();
      } finally {
        stop();
        server.clear();
      }
    },
  );

  it.each(['logout', 'identity-change', 'clear'] as const)(
    'discards an already resolved production Flight stream after %s',
    async (reason) => {
      const queryKey = ['token'];
      const server = new QueryClient();
      let release!: (value: AccessTokenResult) => void;
      const pending = server.prefetchQuery({
        queryKey,
        queryFn: () =>
          new Promise<AccessTokenResult>((resolve) => {
            release = resolve;
          }),
      });
      const snapshot = dehydrate(server, { shouldDehydrateQuery: () => true });
      release(aliceToken);
      await pending;
      // In production a fulfilled React Flight chunk invokes then synchronously.
      // TanStack hydrates this path through setState, including fetchStatus.
      const { createFromNodeStream } = createRequire(import.meta.url)(
        'next/dist/compiled/react-server-dom-webpack/cjs/react-server-dom-webpack-client.node.production.js',
      );
      for (const entry of snapshot.queries) {
        const chunk = JSON.stringify(await entry.promise);
        const flight = await createFromNodeStream(
          Readable.from([Buffer.from(`0:{"token":"$@1"}\n1:${chunk}\n`)]),
          { moduleMap: {}, serverModuleMap: {}, moduleLoading: null },
        );
        await flight.token;
        const fulfilled = vi.fn();
        flight.token.then(fulfilled);
        expect(fulfilled).toHaveBeenCalledWith(aliceToken);
        entry.promise = flight.token;
        entry.dehydratedAt = Date.now() + 1000;
      }
      useAccessToken({ queryKey, initialData: aliceToken, enabled: false });
      const token = observerForLastHook();
      const seen: unknown[] = [];
      const stop = token.subscribe(({ data }) => seen.push(data));
      try {
        notifyAuthStateChange(
          reason,
          reason === 'identity-change' ? 'bob' : null,
        );
        hydrate(queryClient, snapshot);
        expect(token.getCurrentResult().data).toBeUndefined();
        expect(seen).not.toContainEqual(aliceToken);
        expect(queryClient.getQueryData(queryKey)).toBeUndefined();
      } finally {
        stop();
        server.clear();
      }
    },
  );

  it('clears other keys if an observer throws during logout and never publishes a successful empty token', () => {
    useAccessToken({ initialData: aliceToken, enabled: false });
    const token = observerForLastHook();
    const states: unknown[] = [];
    const stop = token.subscribe(({ status, data }) => {
      states.push([status, data]);
      throw new Error('broken subscriber');
    });
    useAccessToken({
      queryKey: ['reports'],
      initialData: aliceToken,
      enabled: false,
    });
    const reports = observerForLastHook();
    const stopReports = reports.subscribe(() => {});
    try {
      onLogoutFormSubmit();
      expect(reports.getCurrentResult().data).toBeUndefined();
      expect(token.getCurrentResult().data).toBeUndefined();
      expect(states).toEqual([['pending', undefined]]);
    } finally {
      stopReports();
      stop();
    }
  });

  it('does not publish an empty profile or restore outgoing permissions during a tenant switch', async () => {
    useUserProfile({
      initialData: { ...alice, role: 'admin' },
      enabled: false,
      select: (user) => user && { id: user.sub, role: user.role },
      structuralSharing: (old, next) => old ?? next,
    });
    const profile = observerForLastHook();
    const seen: unknown[] = [];
    const stop = profile.subscribe(({ data }) => {
      seen.push(data);
      if (!data) void queryClient.cancelQueries();
    });
    vi.stubGlobal('fetch', async () =>
      Response.json({ user: { ...alice, tnt: 'b', role: 'member' } }),
    );
    try {
      await profile.refetch();
      expect(profile.getCurrentResult().data).toEqual({
        id: alice.sub,
        role: 'member',
      });
      expect(seen).not.toContain(undefined);
    } finally {
      stop();
    }
  });

  it.each(['identity-change', 'logout', 'clear'] as const)(
    'clears caches before earlier public listeners read tokens during %s',
    async (reason) => {
      let result: Promise<AccessTokenResult> | undefined;
      let observed: unknown = aliceToken;
      const off = subscribeAuthStateChange(() => {
        observed = token.getCurrentResult().data;
        result = provider.getAccessToken();
      });
      const provider = createAccessTokenProvider();
      useAccessToken({ initialData: aliceToken, enabled: false });
      const token = observerForLastHook();
      const stop = token.subscribe(() => {});
      const fresh = { ...aliceToken, accessToken: 'new' };
      const fetch = vi
        .fn()
        .mockResolvedValueOnce(Response.json(aliceToken))
        .mockResolvedValueOnce(
          reason === 'logout'
            ? Response.json({ error: 'ERR_MISSING_SESSION' }, { status: 401 })
            : Response.json(fresh),
        );
      vi.stubGlobal('fetch', fetch);
      try {
        expect(await provider.getAccessToken()).toEqual(aliceToken);
        notifyAuthStateChange(
          reason,
          reason === 'identity-change' ? 'bob' : null,
        );
        if (reason === 'logout') {
          await expect(result).rejects.toMatchObject({
            rawError: 'ERR_MISSING_SESSION',
          });
        } else {
          expect(await result).toEqual(fresh);
          expect(await provider.getAccessToken()).toEqual(fresh);
        }
        expect(observed).toBeUndefined();
        expect(fetch).toHaveBeenCalledTimes(2);
      } finally {
        stop();
        off();
        provider.dispose();
      }
    },
  );

  it('checks provider generation when a query observer reads during cache invalidation', async () => {
    useAccessToken({ initialData: aliceToken, enabled: false });
    const token = observerForLastHook();
    const provider = createAccessTokenProvider();
    const fresh = { ...aliceToken, accessToken: 'bob' };
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(Response.json(aliceToken))
      .mockResolvedValueOnce(Response.json(fresh));
    vi.stubGlobal('fetch', fetch);
    let result: Promise<AccessTokenResult> | undefined;
    const stop = token.subscribe(({ data }) => {
      if (!data) result = provider.getAccessToken();
    });
    try {
      expect(await provider.getAccessToken()).toEqual(aliceToken);
      notifyAuthStateChange('identity-change', 'bob');
      expect(await result).toEqual(fresh);
      expect(await provider.getAccessToken()).toEqual(fresh);
      expect(fetch).toHaveBeenCalledTimes(2);
    } finally {
      stop();
      provider.dispose();
    }
  });

  it.each([
    { action: 'cancel', source: 'fetch' },
    { action: 'unmount', source: 'fetch' },
    { action: 'cancel', source: 'hydration' },
    { action: 'unmount', source: 'hydration' },
  ])(
    'keeps the incoming profile from $source when a switch listener triggers $action',
    async ({ action, source }) => {
      const queryKey = ['current-profile'];
      const incoming = { sub: 'bob', tnt: 'b' };
      const events: Array<string | null | undefined> = [];
      const off = subscribeAuthStateChange((event) => {
        events.push(event.subject);
        if (event.subject !== 'bob') return;
        if (action === 'cancel') void queryClient.cancelQueries();
        else stop();
      });
      useUserProfile({ queryKey, initialData: alice, staleTime: Infinity });
      const profile = observerForLastHook();
      const stop = profile.subscribe(() => {});
      let release!: (response: Response) => void;
      const response = new Promise<Response>((resolve) => {
        release = resolve;
      });
      vi.stubGlobal('fetch', () => response);
      try {
        const pending = profile.refetch();
        if (source === 'hydration') {
          const server = new QueryClient();
          server.setQueryData(queryKey, incoming, {
            updatedAt: Date.now() + 1000,
          });
          hydrate(queryClient, dehydrate(server));
          server.clear();
        }
        release(
          Response.json({ user: source === 'hydration' ? alice : incoming }),
        );
        await pending;
        expect(events).toEqual(['bob']);
        expect(queryClient.getQueryData(queryKey)).toEqual(incoming);
        expect(observerForLastHook().getCurrentResult().data).toEqual(incoming);
      } finally {
        off();
        stop();
      }
    },
  );

  it('does not merge the old tenant into the new profile on an account switch', async () => {
    const incoming = { ...alice, tnt: 'b' };
    useUserProfile({
      initialData: alice,
      enabled: false,
      structuralSharing: (old, next) => old ?? next,
    });
    const profile = observerForLastHook();
    const stop = profile.subscribe(() => {});
    vi.stubGlobal('fetch', async () => Response.json({ user: incoming }));
    const events = vi.fn();
    const off = subscribeAuthStateChange(events);
    try {
      expect((await profile.refetch()).data).toEqual(incoming);
      expect(events).toHaveBeenCalledTimes(1);
    } finally {
      off();
      stop();
    }
  });

  it.each(['hook', 'imperative'])(
    'remembers the tenant across a projected %s profile during refresh recovery',
    async (source) => {
      let user: { sub: string; tnt?: string } = alice;
      vi.stubGlobal('fetch', async (url: string) => {
        if (url === '/refresh')
          return Response.json(
            { error: 'ERR_INVALID_REFRESH_TOKEN' },
            { status: 401 },
          );
        return Response.json(
          url === '/auth/session'
            ? { user }
            : {
                ...aliceToken,
                accessToken: user.tnt === 'b' ? 'alice-b' : 'alice-a',
              },
        );
      });
      useUserProfile({ enabled: false });
      const profile = observerForLastHook();
      const stopProfile = profile.subscribe(() => {});
      useAccessToken({ enabled: false });
      const token = observerForLastHook();
      const stopToken = token.subscribe(() => {});
      const provider = createAccessTokenProvider();
      const read = async () =>
        source === 'hook' ? (await profile.refetch()).data : fetchUserProfile();
      try {
        expect(await read()).toEqual(alice);
        await expect(
          fetchAccessToken({ route: '/refresh', refresh: true }),
        ).rejects.toMatchObject({ status: 401 });
        user = { sub: 'alice' };
        expect(await read()).toEqual(user);
        expect((await token.refetch()).data).toEqual(aliceToken);
        expect(await provider.getAccessToken()).toEqual(aliceToken);
        user = { sub: 'alice', tnt: 'b' };
        expect(await read()).toEqual(user);
        expect(token.getCurrentResult().data).toBeUndefined();
        expect((await provider.getAccessToken()).accessToken).toBe('alice-b');
      } finally {
        stopProfile();
        stopToken();
        provider.dispose();
      }
    },
  );

  it.each(['logout', 'identity-change', 'clear'] as const)(
    'rejects late server results after %s even when newer than a fresh client result',
    async (reason) => {
      const server = new QueryClient();
      const queryKey = ['token'];
      const fresh = { ...aliceToken, accessToken: 'bob' };
      useAccessToken({ queryKey, initialData: aliceToken, enabled: false });
      const token = observerForLastHook();
      const seen: unknown[] = [];
      const stop = token.subscribe(({ data }) => seen.push(data));
      try {
        if (reason === 'logout') {
          vi.stubGlobal(
            'fetch',
            async () => new Response(null, { status: 401 }),
          );
          await fetchUserProfile();
        } else {
          notifyAuthStateChange(
            reason,
            reason === 'identity-change' ? 'bob' : null,
          );
        }
        expect(token.getCurrentResult().data).toBeUndefined();
        // The server request used the old cookies but completed after the event.
        server.setQueryData(queryKey, aliceToken, {
          updatedAt: Date.now() + 1000,
        });
        const snapshot = dehydrate(server);
        hydrate(queryClient, snapshot);
        expect(token.getCurrentResult().data).toBeUndefined();
        vi.stubGlobal('fetch', async () => Response.json(fresh));
        await token.refetch();
        hydrate(queryClient, snapshot);
        expect(token.getCurrentResult().data).toEqual(fresh);
        expect(queryClient.getQueryData(queryKey)).toEqual(fresh);
        expect(seen).not.toContainEqual(aliceToken);
      } finally {
        stop();
        server.clear();
      }
    },
  );

  it('rejects a streamed preload arriving after a new account has fetched its token', async () => {
    const server = new QueryClient();
    const queryKey = ['token'];
    const fresh = { ...aliceToken, accessToken: 'bob' };
    let release!: (result: AccessTokenResult) => void;
    const prefetch = server.prefetchQuery({
      queryKey,
      queryFn: () =>
        new Promise<AccessTokenResult>((resolve) => {
          release = resolve;
        }),
    });
    useAccessToken({ queryKey, initialData: aliceToken, enabled: false });
    const token = observerForLastHook();
    const stop = token.subscribe(() => {});
    try {
      notifyAuthStateChange('identity-change', 'bob');
      vi.stubGlobal('fetch', async () => Response.json(fresh));
      await token.refetch();
      const snapshot = dehydrate(server, { shouldDehydrateQuery: () => true });
      for (const query of snapshot.queries)
        query.dehydratedAt = Date.now() + 1000;
      hydrate(queryClient, snapshot);
      release(aliceToken);
      await prefetch;
      await queryClient.getQueryCache().find({ queryKey })?.promise;
      expect(token.getCurrentResult().data).toEqual(fresh);
    } finally {
      stop();
      server.clear();
    }
  });

  it('guards recreated auth queries without blocking unrelated hydration or live refetches', async () => {
    const queryKey = ['token'];
    const server = new QueryClient();
    server.setQueryData(queryKey, aliceToken);
    server.setQueryData(['settings'], 'keep');
    useAccessToken({ queryKey, enabled: false, initialData: aliceToken });
    const token = observerForLastHook();
    const stop = token.subscribe(() => {});
    try {
      notifyAuthStateChange('clear');
      queryClient.clear();
      hydrate(queryClient, dehydrate(server));
      expect(queryClient.getQueryData(queryKey)).toBeUndefined();
      expect(queryClient.getQueryData(['settings'])).toBe('keep');
      const fresh = { ...aliceToken, accessToken: 'bob' };
      vi.stubGlobal('fetch', async () => Response.json(fresh));
      await token.refetch();
      expect(token.getCurrentResult().data).toEqual(fresh);
    } finally {
      stop();
      server.clear();
    }
  });

  it.each(['hydrate', 'initialData'])(
    'rejects %s on the first mount after a confirmed logout',
    async (source) => {
      const queryKey = ['token'];
      if (source === 'hydrate') {
        const server = new QueryClient();
        server.setQueryData(queryKey, aliceToken);
        hydrate(queryClient, dehydrate(server));
        server.clear();
      }
      vi.stubGlobal('fetch', async () => new Response(null, { status: 401 }));
      await fetchUserProfile();
      useAccessToken({
        queryKey,
        staleTime: Infinity,
        enabled: false,
        initialData: source === 'initialData' ? aliceToken : undefined,
      });
      expect(observerForLastHook().getCurrentResult().data).toBeUndefined();
    },
  );

  it.each([
    { incoming: { sub: 'bob', tnt: 'a' }, preload: false },
    { incoming: { sub: 'alice', tnt: 'b' }, preload: false },
    { incoming: { sub: 'bob', tnt: 'b' }, preload: true },
  ])(
    'retains identity through refresh failure and token recovery before $incoming.sub in $incoming.tnt',
    async ({ incoming, preload }) => {
      let user = alice;
      vi.stubGlobal('fetch', async (url: string) => {
        if (url === '/refresh')
          return Response.json(
            { error: 'ERR_INVALID_REFRESH_TOKEN' },
            { status: 401 },
          );
        return Response.json(
          url === '/auth/session'
            ? { user }
            : { ...aliceToken, accessToken: `${user.sub}-${user.tnt}` },
        );
      });
      const provider = createAccessTokenProvider();
      useUserProfile({
        initialData: preload ? alice : undefined,
        enabled: false,
      });
      useAccessToken({ enabled: false });
      const token = observerForLastHook();
      const stop = token.subscribe(() => {});
      try {
        if (!preload) await fetchUserProfile();
        await expect(
          fetchAccessToken({ route: '/refresh', refresh: true }),
        ).rejects.toMatchObject({ status: 401 });
        await token.refetch();
        expect(token.getCurrentResult().data).toEqual(aliceToken);
        expect(await provider.getAccessToken()).toEqual(aliceToken);
        user = incoming;
        expect(await fetchUserProfile()).toEqual(incoming);
        expect(token.getCurrentResult().data).toBeUndefined();
        expect((await provider.getAccessToken()).accessToken).toBe(
          `${incoming.sub}-${incoming.tnt}`,
        );
      } finally {
        stop();
        provider.dispose();
      }
    },
  );

  it.each(['mounted', 'refetching', 'collected'])(
    'tracks late profile hydration when the profile is %s',
    async (scenario) => {
      const queryKey = ['profile'];
      const server = new QueryClient();
      const bob = { sub: 'bob', tnt: 'a' };
      useUserProfile({
        queryKey,
        enabled: false,
        gcTime: 0,
        initialData: scenario === 'collected' ? undefined : alice,
      });
      const profile = observerForLastHook();
      const stopProfile = profile.subscribe(() => {});
      const cleanup = harness.cleanups.pop();
      useAccessToken({ enabled: false, initialData: aliceToken });
      const token = observerForLastHook();
      const stop = token.subscribe(() => {});
      const changes = vi.fn();
      const off = subscribeAuthStateChange(changes);
      try {
        let release!: (result: Response) => void;
        const delayed = new Promise<Response>((resolve) => {
          release = resolve;
        });
        vi.stubGlobal('fetch', () => delayed);
        const pending =
          scenario === 'refetching' ? profile.refetch() : undefined;
        const preload = scenario === 'collected' ? alice : bob;
        server.setQueryData(queryKey, preload, {
          updatedAt: Date.now() + 1000,
        });
        hydrate(queryClient, dehydrate(server));
        expect(profile.getCurrentResult().data).toEqual(preload);
        release(Response.json({ user: alice }));
        await pending;
        expect(profile.getCurrentResult().data).toEqual(preload);
        expect(profile.getCurrentResult().isFetching).toBe(false);
        if (scenario === 'collected') {
          expect(token.getCurrentResult().data).toEqual(aliceToken);
          stopProfile();
          cleanup?.();
          await vi.waitFor(() =>
            expect(queryClient.getQueryState(queryKey)).toBeUndefined(),
          );
          vi.stubGlobal('fetch', async () => Response.json({ user: bob }));
          await fetchUserProfile();
        }
        expect(token.getCurrentResult().data).toBeUndefined();
        expect(changes).toHaveBeenCalledTimes(1);
      } finally {
        if (scenario !== 'collected') {
          stopProfile();
          cleanup?.();
        }
        off();
        stop();
        server.clear();
      }
    },
  );

  it.each(['hook', 'defaults'])(
    'does not expose a %s profile placeholder on reset after logout',
    async (source) => {
      if (source === 'defaults')
        queryClient.setQueryDefaults([], { placeholderData: alice });
      useUserProfile({
        initialData: alice,
        enabled: false,
        ...(source === 'hook' && { placeholderData: alice }),
      });
      const profile = observerForLastHook();
      const stop = profile.subscribe(() => {});
      try {
        vi.stubGlobal('fetch', async () => new Response(null, { status: 401 }));
        await fetchUserProfile();
        await queryClient.resetQueries();
        expect(profile.getCurrentResult().data).toBeUndefined();
        expect(profile.getCurrentResult().isPlaceholderData).toBe(false);
      } finally {
        stop();
      }
    },
  );

  it.each(['logout', 'identity-change', 'clear'] as const)(
    'rejects replay of a hydration snapshot after %s, including after a reset',
    async (reason) => {
      const queryKey = ['workspace', 'token'];
      const server = new QueryClient();
      server.setQueryData(queryKey, aliceToken, {
        updatedAt: Date.now() - 1000,
      });
      const snapshot = dehydrate(server);
      server.clear();
      hydrate(queryClient, snapshot);
      useAccessToken({ queryKey, enabled: false, staleTime: Infinity });
      const observer = observerForLastHook();
      const seen: unknown[] = [];
      const stop = observer.subscribe(({ data }) => seen.push(data));
      try {
        expect(observer.getCurrentResult().data).toEqual(aliceToken);
        if (reason === 'logout') {
          vi.stubGlobal(
            'fetch',
            async () => new Response(null, { status: 401 }),
          );
          await fetchUserProfile();
        } else {
          notifyAuthStateChange(
            reason,
            reason === 'identity-change' ? 'bob' : null,
          );
        }
        hydrate(queryClient, snapshot);
        expect(observer.getCurrentResult().data).toBeUndefined();
        await queryClient.resetQueries();
        hydrate(queryClient, snapshot);
        expect(observer.getCurrentResult().data).toBeUndefined();
        expect(seen).not.toContainEqual(aliceToken);
        const fresh = { ...aliceToken, accessToken: 'bob-b' };
        vi.stubGlobal('fetch', async () => Response.json(fresh));
        await observer.refetch();
        hydrate(queryClient, snapshot);
        expect(observer.getCurrentResult().data).toEqual(fresh);
      } finally {
        stop();
      }
    },
  );

  it.each(['before', 'after'])(
    'discards a streamed token when its custom key first mounts %s the old promise resolves',
    async (timing) => {
      const server = new QueryClient();
      const queryKey = ['workspace', 'streamed'];
      let release!: (token: AccessTokenResult) => void;
      const pending = new Promise<AccessTokenResult>((resolve) => {
        release = resolve;
      });
      const prefetch = server.prefetchQuery({
        queryKey,
        queryFn: () => pending,
      });
      hydrate(
        queryClient,
        dehydrate(server, { shouldDehydrateQuery: () => true }),
      );
      const streamed = queryClient.getQueryCache().find({ queryKey })?.promise;
      useUserProfile({ initialData: alice, staleTime: Infinity });
      const profile = observerForLastHook();
      const stop = profile.subscribe(() => {});
      vi.stubGlobal('fetch', async () =>
        Response.json({ user: { sub: 'bob', tnt: 'b' } }),
      );
      await profile.refetch();
      if (timing === 'after') {
        release(aliceToken);
        await streamed;
      }
      useAccessToken({ queryKey, enabled: false, staleTime: Infinity });
      const observer = observerForLastHook();
      const unsubscribe = observer.subscribe(() => {});
      try {
        release(aliceToken);
        await prefetch;
        await streamed?.catch(() => {});
        expect(profile.getCurrentResult().data).toMatchObject({ sub: 'bob' });
        expect(observer.getCurrentResult().data).toBeUndefined();
      } finally {
        unsubscribe();
        stop();
        server.clear();
      }
    },
  );

  it.each([
    { sub: 'bob', tnt: 'a' },
    { sub: 'alice', tnt: 'b' },
  ])(
    'invalidates tokens when a replacement preload changes identity to $sub in $tnt',
    async (replacement) => {
      useUserProfile({
        queryKey: ['profile'],
        initialData: alice,
        gcTime: 0,
        staleTime: Infinity,
      });
      const stopProfile = observerForLastHook().subscribe(() => {});
      const cleanup = harness.cleanups.pop();
      useAccessToken({ initialData: aliceToken, enabled: false });
      const token = observerForLastHook();
      const stopToken = token.subscribe(() => {});
      stopProfile();
      cleanup?.();
      await vi.waitFor(() =>
        expect(queryClient.getQueryState(['profile'])).toBeUndefined(),
      );
      expect(token.getCurrentResult().data).toEqual(aliceToken);
      vi.stubGlobal('fetch', async () => Response.json({ user: replacement }));
      useUserProfile({
        queryKey: ['profile'],
        initialData: replacement,
        staleTime: Infinity,
      });
      const incoming = observerForLastHook();
      const stop = incoming.subscribe(() => {});
      try {
        expect(incoming.getCurrentResult().data).toEqual(replacement);
        expect(token.getCurrentResult().data).toBeUndefined();
        await incoming.refetch();
        expect(token.getCurrentResult().data).toBeUndefined();
      } finally {
        stop();
        stopToken();
      }
    },
  );

  it.each([false, true])(
    'clears imperative and hook tokens on a tenant switch (intermediate profile omits tnt: %s)',
    async (omitTenant) => {
      let tnt: string | undefined = 'a';
      vi.stubGlobal('fetch', async (url: string) =>
        Response.json(
          url === '/auth/session'
            ? { user: { sub: 'alice', tnt } }
            : { ...aliceToken, accessToken: `alice-${tnt}` },
        ),
      );
      const provider = createAccessTokenProvider();
      const changes = vi.fn();
      const off = subscribeAuthStateChange(changes);
      useAccessToken({ enabled: false });
      const token = observerForLastHook();
      const stop = token.subscribe(() => {});
      try {
        await fetchUserProfile();
        await token.refetch();
        expect(await provider.getAccessToken()).toEqual(aliceToken);
        if (omitTenant) {
          tnt = undefined;
          await fetchUserProfile();
          expect(changes).not.toHaveBeenCalled();
          expect(token.getCurrentResult().data).toEqual(aliceToken);
        }
        tnt = 'b';
        await fetchUserProfile();
        expect(token.getCurrentResult().data).toBeUndefined();
        expect(await provider.getAccessToken()).toMatchObject({
          accessToken: 'alice-b',
        });
        await fetchUserProfile();
        expect(changes).toHaveBeenCalledTimes(1);
        expect(changes).toHaveBeenCalledWith(
          expect.objectContaining({
            reason: 'identity-change',
            subject: 'alice',
          }),
        );
      } finally {
        stop();
        off();
        provider.dispose();
      }
    },
  );

  it.each(['hook', 'defaults'])(
    'clears every query despite a %s structural sharing function',
    async (source) => {
      const merge = vi.fn((_old: unknown, data: unknown) => {
        if (data == null) throw new Error('expected an object');
        return data;
      });
      const options = source === 'hook' ? { structuralSharing: merge } : {};
      if (source === 'defaults')
        queryClient.setQueryDefaults([], { structuralSharing: merge });
      useAccessToken({ ...options, initialData: aliceToken, enabled: false });
      const token = observerForLastHook();
      useUserProfile({ ...options, initialData: alice, enabled: false });
      const profile = observerForLastHook();
      useAccessToken({
        queryKey: ['second'],
        initialData: aliceToken,
        enabled: false,
      });
      const second = observerForLastHook();
      const observers = [token, profile, second];
      const stops = observers.map((o) => o.subscribe(() => {}));
      // The initial profile can be shared normally. Clearing is unconditional.
      merge.mockClear();
      vi.stubGlobal('fetch', async () =>
        Response.json({ error: 'ERR_MISSING_SESSION' }, { status: 401 }),
      );
      try {
        await token.refetch();
        expect(token.getCurrentResult().error).toMatchObject({
          rawError: 'ERR_MISSING_SESSION',
        });
        expect(observers.map((o) => o.getCurrentResult().data)).toEqual([
          undefined,
          undefined,
          undefined,
        ]);
        expect(merge).not.toHaveBeenCalled();
      } finally {
        for (const stop of stops) stop();
      }
    },
  );

  it('refetches an invalidated disabled profile once when enabled', async () => {
    const fetch = vi.fn(async () => Response.json({ user: { sub: 'bob' } }));
    vi.stubGlobal('fetch', fetch);
    useUserProfile({ enabled: false, staleTime: Infinity, initialData: alice });
    const profile = observerForLastHook();
    const stop = profile.subscribe(() => {});
    try {
      notifyAuthStateChange('identity-change', 'bob');
      expect(profile.getCurrentResult().data).toBeUndefined();
      expect(fetch).not.toHaveBeenCalled();
      profile.setOptions({ ...profile.options, enabled: true });
      expect(profile.getCurrentResult().isFetching).toBe(true);
      await profile.refetch({ cancelRefetch: false });
      expect(profile.getCurrentResult().data).toEqual({ sub: 'bob' });
      expect(fetch).toHaveBeenCalledTimes(1);
    } finally {
      stop();
    }
  });

  it.each(['ERR_MISSING_SESSION', 'ERR_INVALID_REFRESH_TOKEN'])(
    'does not restore a token on unmount during a retry after %s',
    async (error) => {
      const queryKey = ['token'];
      const token = {
        accessToken: 'alice',
        expiresAt: Date.now() / 1000 + 600,
      };
      vi.stubGlobal(
        'fetch',
        vi
          .fn()
          .mockResolvedValueOnce(Response.json(token))
          .mockResolvedValueOnce(Response.json({ error }, { status: 401 })),
      );
      useAccessToken({
        queryKey,
        retry: 3,
        retryDelay: 1000,
        staleTime: Infinity,
        structuralSharing: (previous, incoming) => incoming ?? previous,
      });
      const observer = observerForLastHook();
      const stop = observer.subscribe(() => {});
      await observer.refetch({ cancelRefetch: false });
      expect(observer.getCurrentResult().data).toEqual(token);
      const pending = observer.refetch();
      try {
        await vi.waitFor(() =>
          expect(observer.getCurrentResult().failureCount).toBe(1),
        );
        expect(observer.getCurrentResult().data).toBeUndefined();
      } finally {
        stop();
        unmountHooks();
      }
      await pending;
      expect(queryClient.getQueryData(queryKey)).toBeUndefined();
      useAccessToken({ queryKey, staleTime: Infinity, enabled: false });
      expect(observerForLastHook().getCurrentResult().data).toBeUndefined();
    },
  );

  it.each(['default', 'custom'])(
    'discards a hydrated %s token that had never mounted before the account changed',
    async (key) => {
      const server = new QueryClient();
      const tokenKey =
        key === 'default'
          ? [
              'mondo-auth',
              'access-token',
              '/auth/access-token',
              undefined,
              undefined,
              undefined,
              undefined,
            ]
          : ['workspace', 'token'];
      server.setQueryData(tokenKey, {
        accessToken: 'alice',
        expiresAt: Date.now() / 1000 + 600,
      });
      server.setQueryData(['mondo-auth', 'user-profile', '/auth/session'], {
        sub: 'alice',
      });
      server.setQueryData(['unrelated'], 'keep');
      hydrate(queryClient, dehydrate(server));
      server.clear();
      vi.stubGlobal('fetch', async () =>
        Response.json({ user: { sub: 'bob' } }),
      );
      useUserProfile({ staleTime: Infinity });
      const profile = observerForLastHook();
      const stop = profile.subscribe(() => {});
      try {
        expect(profile.getCurrentResult().data).toEqual({ sub: 'alice' });
        await profile.refetch();
        expect(profile.getCurrentResult().data).toEqual({ sub: 'bob' });
        if (key === 'default')
          expect(queryClient.getQueryData(tokenKey)).toBeUndefined();
      } finally {
        stop();
      }
      useAccessToken({
        ...(key === 'custom' && { queryKey: tokenKey }),
        staleTime: Infinity,
        enabled: false,
      });
      expect(observerForLastHook().getCurrentResult().data).toBeUndefined();
      expect(queryClient.getQueryData(['unrelated'])).toBe('keep');
    },
  );

  it('remembers a preloaded subject after the profile query is garbage collected', async () => {
    const queryKey = ['profile'];
    useUserProfile({
      queryKey,
      gcTime: 0,
      staleTime: Infinity,
      initialData: { sub: 'alice', tnt: 'tenant' },
    });
    const profile = observerForLastHook();
    const stopProfile = profile.subscribe(() => {});
    const cleanupProfile = harness.cleanups.pop();
    useAccessToken({
      enabled: false,
      initialData: { accessToken: 'alice', expiresAt: Date.now() / 1000 + 600 },
    });
    const token = observerForLastHook();
    const stopToken = token.subscribe(() => {});
    try {
      stopProfile();
      cleanupProfile?.();
      await vi.waitFor(() =>
        expect(queryClient.getQueryState(queryKey)).toBeUndefined(),
      );
      expect(token.getCurrentResult().data).toMatchObject({
        accessToken: 'alice',
      });
      vi.stubGlobal('fetch', async () =>
        Response.json({ user: { sub: 'bob' } }),
      );
      expect(await fetchUserProfile()).toEqual({ sub: 'bob' });
      expect(token.getCurrentResult().data).toBeUndefined();
    } finally {
      stopToken();
    }
  });

  it.each(['hook', 'defaults'])(
    'does not expose a %s placeholder token after a key change and logout',
    async (source) => {
      const token = {
        accessToken: 'alice',
        expiresAt: Date.now() / 1000 + 600,
      };
      if (source === 'defaults')
        queryClient.setQueryDefaults(['token'], {
          placeholderData: keepPreviousData,
        });
      const render = (id: number) =>
        useAccessToken({
          queryKey: ['token', id],
          ...(id === 1 && { initialData: token }),
          ...(source === 'hook' && { placeholderData: keepPreviousData }),
          staleTime: Infinity,
        });
      vi.stubGlobal('fetch', async (url: string, init: RequestInit) =>
        url === '/auth/session'
          ? new Response(null, { status: 401 })
          : new Promise<Response>((_, reject) => {
              init.signal?.addEventListener('abort', () =>
                reject(init.signal?.reason),
              );
            }),
      );
      render(1);
      const observer = observerForLastHook();
      const stop = observer.subscribe(() => {});
      expect(observer.getCurrentResult().data).toEqual(token);
      harness.cleanups.pop()?.();
      render(2);
      try {
        observer.setOptions(harness.lastQueryOptions as QueryObserverOptions);
        expect(observer.getCurrentResult().isFetching).toBe(true);
        await fetchUserProfile();
        expect(observer.getCurrentResult().data).toBeUndefined();
        expect(observer.getCurrentResult().isPlaceholderData).toBe(false);
      } finally {
        stop();
      }
    },
  );

  it.each(['clear', 'removeQueries'] as const)(
    'keeps mounted auth queries tracked across %s and refetch',
    async (method) => {
      vi.stubGlobal('fetch', async (url: string) =>
        Response.json(
          url === '/auth/session'
            ? { user: { sub: 'alice' } }
            : {
                accessToken: 'alice-token',
                expiresAt: Date.now() / 1000 + 600,
              },
        ),
      );
      useAccessToken({ staleTime: Infinity });
      const token = new QueryObserver(
        queryClient,
        harness.lastQueryOptions as QueryObserverOptions,
      );
      useUserProfile({ staleTime: Infinity });
      const profile = new QueryObserver(
        queryClient,
        harness.lastQueryOptions as QueryObserverOptions,
      );
      const observers = [token, profile];
      const unsubscribe = observers.map((observer) =>
        observer.subscribe(() => {}),
      );
      try {
        await Promise.all(observers.map((observer) => observer.refetch()));
        queryClient[method]();
        // The old observers still point at the removed queries here.
        expect(token.getCurrentResult().data).toBeUndefined();
        expect(profile.getCurrentResult().data).toBeUndefined();
        onLogoutFormSubmit();
        expect(token.getCurrentResult().data).toBeUndefined();
        expect(profile.getCurrentResult().data).toBeUndefined();
        resetTrackedUserSubject();
        await Promise.all(observers.map((observer) => observer.refetch()));
        expect(token.getCurrentResult().data).toMatchObject({
          accessToken: 'alice-token',
        });
        expect(profile.getCurrentResult().data).toMatchObject({ sub: 'alice' });
        onLogoutFormSubmit();
        expect(token.getCurrentResult().data).toBeUndefined();
        expect(profile.getCurrentResult().data).toBeUndefined();
      } finally {
        for (const stop of unsubscribe) stop();
      }
    },
  );

  it.each([
    'initialData',
    'hydration',
    'initialData then 403',
    'hydration then 403',
    'signed-out visit then initialData',
    'signed-out visit then both preloaded',
    'signed-out visit then both preloaded then 403',
  ])(
    'clears the outgoing token on the first profile change after %s',
    async (source) => {
      const signedOut = source.startsWith('signed-out');
      if (signedOut) {
        const { fetchUserProfile } = await import('./user');
        vi.stubGlobal('fetch', async () => new Response(null, { status: 401 }));
        expect(await fetchUserProfile()).toBeUndefined();
      }
      const alice = { tnt: 'tenant', sub: 'alice' };
      const key = ['profile', source];
      const hydrated = source.startsWith('hydration');
      const denied = source.endsWith('403');
      if (hydrated) {
        const server = new QueryClient();
        server.setQueryData(key, alice);
        hydrate(queryClient, dehydrate(server));
        server.clear();
      }
      let resolveToken!: (response: Response) => void;
      const next = new Promise<Response>((resolve) => {
        resolveToken = resolve;
      });
      const preloaded = source.includes('both preloaded');
      const aliceToken = {
        accessToken: 'alice-token',
        expiresAt: Date.now() / 1000 + 600,
      };
      const fetch = vi.fn();
      fetch.mockResolvedValueOnce(Response.json(aliceToken));
      if (signedOut)
        fetch.mockResolvedValueOnce(Response.json({ user: alice }));
      if (denied)
        fetch.mockResolvedValueOnce(new Response(null, { status: 403 }));
      fetch
        .mockResolvedValueOnce(Response.json({ user: { sub: 'bob' } }))
        .mockReturnValueOnce(next);
      vi.stubGlobal('fetch', fetch);
      useAccessToken({
        staleTime: Infinity,
        initialData: preloaded ? aliceToken : undefined,
      });
      const token = new QueryObserver(
        queryClient,
        harness.lastQueryOptions as QueryObserverOptions,
      );
      useUserProfile({
        queryKey: key,
        staleTime: Infinity,
        initialData: hydrated ? undefined : alice,
        select: (user) => user?.sub,
      });
      const profile = new QueryObserver(
        queryClient,
        harness.lastQueryOptions as QueryObserverOptions,
      );
      const stopToken = token.subscribe(() => {});
      const stopProfile = profile.subscribe(() => {});
      try {
        if (signedOut) {
          expect(token.getCurrentResult().data).toBeUndefined();
          expect(profile.getCurrentResult().data).toBeUndefined();
        }
        await Promise.all([
          token.refetch({ cancelRefetch: false }),
          signedOut && profile.refetch({ cancelRefetch: false }),
        ]);
        expect(profile.getCurrentResult().data).toBe('alice');
        expect(token.getCurrentResult().data).toMatchObject({
          accessToken: 'alice-token',
        });
        if (denied) {
          await profile.refetch();
          expect(profile.getCurrentResult().data).toBeUndefined();
          expect(token.getCurrentResult().data).toMatchObject({
            accessToken: 'alice-token',
          });
        }
        await profile.refetch();
        expect(profile.getCurrentResult().data).toBe('bob');
        expect(token.getCurrentResult().data).toBeUndefined();
        expect(fetch).toHaveBeenCalledTimes(
          3 + Number(signedOut) + Number(denied),
        );
        resolveToken(
          Response.json({
            accessToken: 'bob-token',
            expiresAt: Date.now() / 1000 + 600,
          }),
        );
        await token.refetch({ cancelRefetch: false });
        expect(token.getCurrentResult().data).toMatchObject({
          accessToken: 'bob-token',
        });
      } finally {
        stopToken();
        stopProfile();
      }
    },
  );

  it('clears a preloaded account when an imperative profile fetch observes the switch first', async () => {
    const { fetchUserProfile } = await import('./user');
    let subject = 'alice';
    vi.stubGlobal('fetch', async (url: string) => {
      return Response.json(
        url === '/auth/session'
          ? { user: { sub: subject } }
          : {
              accessToken: `${subject}-token`,
              expiresAt: Date.now() / 1000 + 600,
            },
      );
    });
    useAccessToken({ enabled: false, staleTime: Infinity });
    const token = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions,
    );
    useUserProfile({
      staleTime: Infinity,
      initialData: { tnt: 'tenant', sub: subject },
    });
    const profile = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions,
    );
    const stopToken = token.subscribe(() => {});
    const stopProfile = profile.subscribe(() => {});
    try {
      await token.refetch();
      expect(token.getCurrentResult().data).toMatchObject({
        accessToken: 'alice-token',
      });
      expect(profile.getCurrentResult().data).toMatchObject({ sub: 'alice' });
      subject = 'bob';
      expect(await fetchUserProfile()).toMatchObject({ sub: 'bob' });
      expect(token.getCurrentResult().data).toBeUndefined();
      await profile.refetch();
      expect(profile.getCurrentResult().data).toMatchObject({ sub: 'bob' });
      expect(token.getCurrentResult().data).toBeUndefined();
    } finally {
      stopToken();
      stopProfile();
    }
  });

  it('clears mounted profile and token immediately on logout without refetching the outgoing account while logout POST is pending', async () => {
    const now = Math.floor(Date.now() / 1000);
    // Simulate a server whose cookies have NOT been cleared yet (logout POST still in flight).
    const fetchMock = vi.fn(
      (
        url: string,
      ): Promise<{
        ok: boolean;
        status: number;
        json: () => Promise<unknown>;
      }> => {
        if (url === '/auth/session') {
          return Promise.resolve({
            ok: true,
            status: 200,
            json: async () => ({
              user: { tnt: 't1', sub: 'user_a', email: 'alice@example.com' },
            }),
          });
        }
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({
            accessToken: 'token-user-a',
            expiresAt: now + 300,
          }),
        });
      },
    );
    vi.stubGlobal('fetch', fetchMock);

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

    useAccessToken();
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
      expect(profileObserver.getCurrentResult().data?.email).toBe(
        'alice@example.com',
      );
      expect(tokenObserver.getCurrentResult().data?.accessToken).toBe(
        'token-user-a',
      );
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);

    // Tab 1 submits the logout form BEFORE the server POST finishes clearing cookies.
    onLogoutFormSubmit();

    // Both mounted observers immediately drop user A's data.
    expect(profileObserver.getCurrentResult().data).toBeUndefined();
    expect(tokenObserver.getCurrentResult().data).toBeUndefined();

    // Wait a macrotask to confirm ZERO refetches occurred while logout POST is pending.
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(profileObserver.getCurrentResult().data).toBeUndefined();
    expect(tokenObserver.getCurrentResult().data).toBeUndefined();

    // A later explicit refetch once the server has cleared the session settles cleanly at undefined.
    fetchMock.mockResolvedValueOnce({
      ok: false,
      status: 401,
      json: async () => ({ error: 'SessionNotFound' }),
    });
    await profileObserver.refetch();
    expect(profileObserver.getCurrentResult().status).toBe('success');
    expect(profileObserver.getCurrentResult().error).toBeNull();
    expect(profileObserver.getCurrentResult().data).toBeUndefined();

    unsubToken();
    unsubProfile();
  });

  it('does not loop when ERR_INVALID_REFRESH_TOKEN coexists with a 200 /auth/session response', async () => {
    let sessionCalls = 0;
    let tokenCalls = 0;

    const fetchMock = vi.fn((url: string) => {
      if (url === '/auth/session') {
        sessionCalls += 1;
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({ user: { tnt: 't1', sub: 'user_a' } }),
        });
      }
      tokenCalls += 1;
      return Promise.resolve({
        ok: false,
        status: 401,
        json: async () => ({
          error: 'ERR_INVALID_REFRESH_TOKEN',
          error_description:
            'The refresh token is invalid, expired, or revoked.',
        }),
      });
    });
    vi.stubGlobal('fetch', fetchMock);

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

    useAccessToken();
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
      expect(sessionCalls).toBe(1);
      expect(tokenCalls).toBe(1);
    });
    await new Promise((resolve) => setTimeout(resolve, 25));

    // Must NOT refetch either endpoint in a loop, and the token observer must
    // preserve the terminal FetchAccessTokenError (not reset to pending/null).
    expect(sessionCalls).toBe(1);
    expect(tokenCalls).toBe(1);
    const tokenResult = tokenObserver.getCurrentResult();
    expect(tokenResult.status).toBe('error');
    expect(tokenResult.fetchStatus).toBe('idle');
    expect(tokenResult.data).toBeUndefined();
    expect(tokenResult.error).toBeInstanceOf(FetchAccessTokenError);
    expect((tokenResult.error as FetchAccessTokenError).status).toBe(401);
    expect((tokenResult.error as FetchAccessTokenError).rawError).toBe(
      'ERR_INVALID_REFRESH_TOKEN',
    );

    // Even if /auth/session is manually refetched for the SAME user_a,
    // terminal refresh failure stays latched and does not trigger another logout broadcast.
    const events: string[] = [];
    const unsub = subscribeAuthStateChange((e) => events.push(e.reason));
    try {
      await profileObserver.refetch();
      await tokenObserver.refetch();
      expect(events).toEqual([]);
    } finally {
      unsub();
      unsubToken();
      unsubProfile();
    }
  });

  it('invalidates cached auth queries (default, custom key, and profile) while unmounted so staleTime Infinity remounts fetch fresh data', async () => {
    const now = Math.floor(Date.now() / 1000);
    let currentUser = 'user_a';
    let currentToken = 'token-user-a';

    const fetchMock = vi.fn((url: string) => {
      if (url === '/auth/session') {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({ user: { tnt: 't1', sub: currentUser } }),
        });
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({ accessToken: currentToken, expiresAt: now + 300 }),
      });
    });
    vi.stubGlobal('fetch', fetchMock);

    const customTokenKey = ['custom-app', 'workspace-token'] as const;

    // Mount profile + custom-key token hooks with staleTime: Infinity
    useUserProfile({ staleTime: Number.POSITIVE_INFINITY });
    const profileOptions = harness.lastQueryOptions as QueryObserverOptions<
      UserProfile<Record<string, unknown>> | null,
      Error,
      UserProfile<Record<string, unknown>> | undefined
    >;
    const profileObs1 = new QueryObserver(queryClient, profileOptions);
    const unsubProfile1 = profileObs1.subscribe(() => {});

    useAccessToken({
      queryKey: customTokenKey,
      staleTime: Number.POSITIVE_INFINITY,
    });
    const tokenOptions = harness.lastQueryOptions as QueryObserverOptions<
      AccessTokenResult,
      Error,
      AccessTokenResult
    >;
    const tokenObs1 = new QueryObserver(queryClient, tokenOptions);
    const unsubToken1 = tokenObs1.subscribe(() => {});

    await vi.waitFor(() => {
      expect(profileObs1.getCurrentResult().data?.sub).toBe('user_a');
      expect(tokenObs1.getCurrentResult().data?.accessToken).toBe(
        'token-user-a',
      );
    });

    // Unmount ALL observers (simulating navigation away while QueryClient stays alive).
    unsubProfile1();
    unsubToken1();

    // Switch identity while unmounted!
    currentUser = 'user_b';
    currentToken = 'token-user-b';
    notifyAuthStateChange('identity-change', 'user_b');

    // Remount with staleTime: Infinity -> MUST NOT return user A's cached profile or token!
    const profileObs2 = new QueryObserver(queryClient, profileOptions);
    const tokenObs2 = new QueryObserver(queryClient, tokenOptions);
    const unsubProfile2 = profileObs2.subscribe(() => {});
    const unsubToken2 = tokenObs2.subscribe(() => {});

    expect(profileObs2.getCurrentResult().data).toBeUndefined();
    expect(tokenObs2.getCurrentResult().data).toBeUndefined();

    await vi.waitFor(() => {
      expect(profileObs2.getCurrentResult().data?.sub).toBe('user_b');
      expect(tokenObs2.getCurrentResult().data?.accessToken).toBe(
        'token-user-b',
      );
    });

    unsubProfile2();
    unsubToken2();
  });

  it('keeps disabled (enabled: false) mounted token observers attached through logout and identity-change while clearing stale data', async () => {
    const now = Math.floor(Date.now() / 1000);
    const fetchMock = vi.fn((url: string) => {
      if (url === '/auth/session') {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: async () => ({ user: { tnt: 't1', sub: 'user_a' } }),
        });
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({
          accessToken: 'manual-token',
          expiresAt: now + 300,
        }),
      });
    });
    vi.stubGlobal('fetch', fetchMock);

    // Mount profile hook FIRST.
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

    // Mount disabled token hook and manually refetch it.
    useAccessToken({ enabled: false });
    const tokenOptions = harness.lastQueryOptions as QueryObserverOptions<
      AccessTokenResult,
      Error,
      AccessTokenResult
    >;
    const disabledTokenObserver = new QueryObserver(queryClient, tokenOptions);
    const unsubToken = disabledTokenObserver.subscribe(() => {});

    await disabledTokenObserver.refetch();
    expect(disabledTokenObserver.getCurrentResult().data?.accessToken).toBe(
      'manual-token',
    );

    // Logout must keep the disabled observer attached AND drop its cached token!
    notifyAuthStateChange('logout', null);
    expect(disabledTokenObserver.getCurrentResult().data).toBeUndefined();
    const cachedQuery = queryClient
      .getQueryCache()
      .find({ queryKey: tokenOptions.queryKey, exact: true });
    expect(cachedQuery?.getObserversCount()).toBe(1);

    unsubToken();
    unsubProfile();
  });

  it('resets a shared resource token query exactly once per auth change across multiple mounted observers and deduplicates BroadcastChannel + storage delivery', async () => {
    const now = Math.floor(Date.now() / 1000);
    const resource = 'https://api.example.com/workspaces/shared';
    let tokenFetchCount = 0;
    const seenSignals: Array<AbortSignal | undefined> = [];

    const storageHandlers: Array<(e: StorageEvent) => void> = [];
    const channels: Array<{
      name: string;
      onmessage: ((event: MessageEvent<unknown>) => void) | null;
      closed: boolean;
    }> = [];

    class MockChannel {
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

    vi.stubGlobal('BroadcastChannel', MockChannel);
    vi.stubGlobal('window', {
      addEventListener: vi.fn((type: string, fn: (e: StorageEvent) => void) => {
        if (type === 'storage') storageHandlers.push(fn);
      }),
      removeEventListener: vi.fn(
        (type: string, fn: (e: StorageEvent) => void) => {
          if (type === 'storage') {
            const i = storageHandlers.indexOf(fn);
            if (i !== -1) storageHandlers.splice(i, 1);
          }
        },
      ),
      localStorage: { setItem: vi.fn() },
    });

    const fetchMock = vi.fn((_url: string, init?: RequestInit) => {
      tokenFetchCount += 1;
      seenSignals.push(init?.signal ?? undefined);
      const count = tokenFetchCount;
      return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({
          accessToken: `resource-token-${count}`,
          expiresAt: now + 300,
          resource,
        }),
      });
    });
    vi.stubGlobal('fetch', fetchMock);

    // Mount TWO consumers sharing the exact same resource query key.
    useAccessToken({ resource });
    const opts1 = harness.lastQueryOptions as QueryObserverOptions<
      AccessTokenResult,
      Error,
      AccessTokenResult
    >;
    const obs1 = new QueryObserver(queryClient, opts1);
    const unsub1 = obs1.subscribe(() => {});

    useAccessToken({ resource });
    const opts2 = harness.lastQueryOptions as QueryObserverOptions<
      AccessTokenResult,
      Error,
      AccessTokenResult
    >;
    const obs2 = new QueryObserver(queryClient, opts2);
    const unsub2 = obs2.subscribe(() => {});

    await vi.waitFor(() => {
      expect(obs1.getCurrentResult().data?.accessToken).toBe(
        'resource-token-1',
      );
      expect(obs2.getCurrentResult().data?.accessToken).toBe(
        'resource-token-1',
      );
    });
    expect(tokenFetchCount).toBe(1);
    expect(seenSignals[0]).toBeInstanceOf(AbortSignal);

    // Deliver the SAME remote identity-change event over BOTH BroadcastChannel and storage!
    const sharedPayload = {
      reason: 'identity-change',
      subject: 'user_b',
      timestamp: Date.now(),
      nonce: 'shared-event-nonce-1',
    };
    const remotePeer = new MockChannel(AUTH_SYNC_CHANNEL_NAME);
    remotePeer.postMessage(sharedPayload);
    for (const handler of storageHandlers) {
      handler({
        key: AUTH_SYNC_STORAGE_KEY,
        newValue: JSON.stringify(sharedPayload),
      } as StorageEvent);
    }

    await vi.waitFor(() => {
      expect(obs1.getCurrentResult().data?.accessToken).toBe(
        'resource-token-2',
      );
      expect(obs2.getCurrentResult().data?.accessToken).toBe(
        'resource-token-2',
      );
    });

    // Exactly ONE additional fetch (total = 2), NOT 3 or 4!
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(tokenFetchCount).toBe(2);

    remotePeer.close();
    unsub1();
    unsub2();
  });

  it.each(['session', 'refresh'] as const)(
    'discards hydrated credentials and delayed cache fills on a repeated %s 401',
    async (failure) => {
      const { fetchUserProfile } = await import('./user');
      const { fetchAccessToken } = await import('./access-token');
      const reportFailure = async () => {
        if (failure === 'session') {
          await expect(fetchUserProfile()).resolves.toBeUndefined();
        } else {
          await expect(
            fetchAccessToken({ route: '/force', refresh: true }),
          ).rejects.toMatchObject({ rawError: 'ERR_INVALID_REFRESH_TOKEN' });
        }
      };
      const events: string[] = [];
      const stop = subscribeAuthStateChange((event) =>
        events.push(event.reason),
      );
      const provider = createAccessTokenProvider();
      let release!: (response: Response) => void;
      let calls = 0;
      vi.stubGlobal('fetch', async (url: string) => {
        if (url === '/auth/session') return new Response(null, { status: 401 });
        if (url === '/force')
          return Response.json(
            { error: 'ERR_INVALID_REFRESH_TOKEN' },
            { status: 401 },
          );
        if (++calls === 1)
          return new Promise<Response>((resolve) => {
            release = resolve;
          });
        return Response.json({ error: 'ERR_MISSING_SESSION' }, { status: 401 });
      });
      await reportFailure();
      const token = {
        accessToken: 'alice',
        expiresAt: Date.now() / 1000 + 600,
      };
      const server = new QueryClient();
      server.setQueryData(['token'], token);
      hydrate(queryClient, dehydrate(server));
      server.clear();
      useAccessToken({
        queryKey: ['token'],
        staleTime: Infinity,
        enabled: false,
      });
      const observer = new QueryObserver(
        queryClient,
        harness.lastQueryOptions as QueryObserverOptions,
      );
      const unsubscribe = observer.subscribe(() => {});
      try {
        // The first failure already rules out hydration, even before mount.
        // A manual cache fill still needs clearing on a repeated failure.
        expect(observer.getCurrentResult().data).toBeUndefined();
        queryClient.setQueryData(['token'], token);
        expect(observer.getCurrentResult().data).toEqual(token);
        const pending = provider.getAccessToken();
        await reportFailure();
        expect(observer.getCurrentResult().data).toBeUndefined();
        release(Response.json(token));
        await expect(pending).rejects.toMatchObject({
          rawError: 'ERR_AUTH_STATE_CHANGED',
        });
        await expect(provider.getAccessToken()).rejects.toMatchObject({
          rawError: 'ERR_MISSING_SESSION',
        });
        expect(calls).toBe(2);
        expect(events).toEqual(
          failure === 'session' ? ['logout'] : ['logout', 'logout'],
        );
      } finally {
        unsubscribe();
        provider.dispose();
        stop();
      }
    },
  );

  it('invalidates token-only clients on terminal 401 ERR_MISSING_SESSION and deduplicates repeated notifications', async () => {
    const now = Math.floor(Date.now() / 1000);
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ accessToken: 'token-a', expiresAt: now + 300 }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        json: async () => ({
          error: 'ERR_MISSING_SESSION',
          error_description: 'A session is required.',
        }),
      })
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

    await expect(
      provider.getAccessToken({ scopes: ['scope:a'] }),
    ).resolves.toMatchObject({ accessToken: 'token-a' });

    await expect(
      provider.getAccessToken({ scopes: ['scope:b'] }),
    ).rejects.toThrow('A session is required.');

    await expect(
      provider.getAccessToken({ scopes: ['scope:a'] }),
    ).rejects.toThrow('A session is required.');

    expect(fetchMock).toHaveBeenCalledTimes(3);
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

    const tab1Provider = createAccessTokenProvider();
    await expect(tab1Provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'tab1-token',
    });

    const tab2Channel = new CrossTabChannel(AUTH_SYNC_CHANNEL_NAME);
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

    await expect(tab1Provider.getAccessToken()).rejects.toThrow();
    expect(fetchMock).toHaveBeenCalledTimes(2);

    tab2Channel.close();
    tab1Provider.dispose();
  });

  it('preserves terminal 401 errors on the initiating token query for both initial ERR_MISSING_SESSION and refresh ERR_INVALID_REFRESH_TOKEN while clearing other queries', async () => {
    const now = Math.floor(Date.now() / 1000);

    // Part 1: Initial mount receives 401 ERR_MISSING_SESSION with retry: false.
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: false,
        status: 401,
        json: async () => ({
          error: 'ERR_MISSING_SESSION',
          error_description: 'A session is required.',
        }),
      })),
    );

    useAccessToken({ retry: false });
    const initialObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsubInitial = initialObs.subscribe(() => {});

    await vi.waitFor(() => {
      expect(initialObs.getCurrentResult().status).toBe('error');
    });
    expect(initialObs.getCurrentResult().fetchStatus).toBe('idle');
    expect(initialObs.getCurrentResult().data).toBeUndefined();
    expect(initialObs.getCurrentResult().error).toBeInstanceOf(
      FetchAccessTokenError,
    );
    expect(
      (initialObs.getCurrentResult().error as FetchAccessTokenError).rawError,
    ).toBe('ERR_MISSING_SESSION');

    unsubInitial();
    queryClient.clear();
    resetTrackedUserSubject();

    // Part 2: Signed-in query with cached token + profile gets 401 ERR_INVALID_REFRESH_TOKEN on refresh.
    let tokenFetches = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url === '/auth/session') {
          return {
            ok: true,
            status: 200,
            json: async () => ({ user: { tnt: 't1', sub: 'user_a' } }),
          };
        }
        tokenFetches += 1;
        if (tokenFetches === 1) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              accessToken: 'initial-token',
              expiresAt: now + 300,
            }),
          };
        }
        return {
          ok: false,
          status: 401,
          json: async () => ({
            error: 'ERR_INVALID_REFRESH_TOKEN',
            error_description: 'Refresh token revoked.',
          }),
        };
      }),
    );

    useUserProfile({ retry: false });
    const profileObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        UserProfile<Record<string, unknown>> | null,
        Error,
        UserProfile<Record<string, unknown>> | undefined
      >,
    );
    const unsubProfile = profileObs.subscribe(() => {});

    useAccessToken({ retry: false });
    const tokenObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsubToken = tokenObs.subscribe(() => {});

    await vi.waitFor(() => {
      expect(profileObs.getCurrentResult().data?.sub).toBe('user_a');
      expect(tokenObs.getCurrentResult().data?.accessToken).toBe(
        'initial-token',
      );
    });

    await tokenObs.refetch();

    // Initiating query cleared its stale token AND reports the terminal 401 error.
    expect(tokenObs.getCurrentResult().status).toBe('error');
    expect(tokenObs.getCurrentResult().fetchStatus).toBe('idle');
    expect(tokenObs.getCurrentResult().data).toBeUndefined();
    expect(tokenObs.getCurrentResult().error).toBeInstanceOf(
      FetchAccessTokenError,
    );
    expect(
      (tokenObs.getCurrentResult().error as FetchAccessTokenError).rawError,
    ).toBe('ERR_INVALID_REFRESH_TOKEN');

    // Other mounted queries (profile) were cleared without refetching.
    expect(profileObs.getCurrentResult().data).toBeUndefined();

    unsubToken();
    unsubProfile();
  });

  it.each(['hook', 'defaults'] as const)(
    'does not reseed %s credentials when an unmounted query returns after an account switch',
    async (source) => {
      const queryKey = ['token'];
      const initialData = vi.fn(() => ({
        accessToken: 'alice-token',
        expiresAt: Date.now() / 1000 + 600,
      }));
      if (source === 'defaults')
        queryClient.setQueryDefaults(queryKey, { initialData });
      const mount = () => {
        useAccessToken({
          queryKey,
          staleTime: Infinity,
          ...(source === 'hook' && { initialData }),
        });
        return new QueryObserver(
          queryClient,
          harness.lastQueryOptions as QueryObserverOptions,
        );
      };
      const alice = mount();
      const stop = alice.subscribe(() => {});
      expect(alice.getCurrentResult().data).toMatchObject({
        accessToken: 'alice-token',
      });
      stop();
      unmountHooks();
      notifyAuthStateChange('identity-change', 'bob');
      expect(queryClient.getQueryData(queryKey)).toBeUndefined();
      vi.stubGlobal('fetch', async () =>
        Response.json({
          accessToken: 'bob-token',
          expiresAt: Date.now() / 1000 + 600,
        }),
      );
      const bob = mount();
      const unsubscribe = bob.subscribe(() => {});
      try {
        expect(bob.getCurrentResult().data).toBeUndefined();
        expect(initialData).toHaveBeenCalledTimes(1);
        expect(bob.getCurrentResult().isFetching).toBe(true);
        await bob.refetch({ cancelRefetch: false });
        expect(bob.getCurrentResult().data).toMatchObject({
          accessToken: 'bob-token',
        });
      } finally {
        unsubscribe();
      }
    },
  );

  it.each([
    'hook',
    'defaults',
    'hydration',
    'setQueryData',
    'observed',
  ] as const)(
    'does not restore %s initialData on a rerender or query reset after logout',
    async (source) => {
      const token = {
        accessToken: 'alice-token',
        expiresAt: Date.now() / 1000 + 600,
      };
      const profile = { sub: 'alice', tnt: 'tenant' };
      if (source !== 'hook') {
        queryClient.setQueryDefaults(['token'], {
          initialData:
            source === 'defaults'
              ? token
              : { ...token, accessToken: 'older-token' },
        });
        queryClient.setQueryDefaults(['profile'], {
          initialData:
            source === 'defaults' ? profile : { ...profile, sub: 'older' },
        });
      }
      if (
        source === 'hydration' ||
        source === 'setQueryData' ||
        source === 'observed'
      ) {
        const preloaded =
          source === 'hydration' ? new QueryClient() : queryClient;
        preloaded.setQueryData(['token'], token);
        preloaded.setQueryData(['profile'], profile);
        if (preloaded !== queryClient) {
          hydrate(queryClient, dehydrate(preloaded));
          preloaded.clear();
        }
      }
      const opts = { enabled: false, staleTime: Infinity };
      const shared =
        source === 'observed'
          ? new QueryObserver(queryClient, {
              ...opts,
              queryKey: ['token'],
              initialData: undefined,
            })
          : undefined;
      const stopShared = shared?.subscribe(() => {});
      useAccessToken({
        queryKey: ['token'],
        ...opts,
        ...(source === 'hook' && { initialData: token }),
      });
      const tokenObserver = new QueryObserver(
        queryClient,
        harness.lastQueryOptions as QueryObserverOptions,
      );
      useUserProfile({
        queryKey: ['profile'],
        ...opts,
        ...(source === 'hook' && { initialData: profile }),
      });
      const profileObserver = new QueryObserver(
        queryClient,
        harness.lastQueryOptions as QueryObserverOptions,
      );
      const observers = [tokenObserver, profileObserver];
      const unsubs = observers.map((observer) => observer.subscribe(() => {}));
      const data = () =>
        observers.map((observer) => observer.getCurrentResult().data);
      try {
        expect(data()).toEqual([token, profile]);
        vi.stubGlobal('fetch', async () => new Response(null, { status: 401 }));
        const { fetchUserProfile } = await import('./user');
        await fetchUserProfile();
        expect(data()).toEqual([undefined, undefined]);
        for (const observer of observers)
          observer.setOptions({ ...observer.options });
        expect(data()).toEqual([undefined, undefined]);
        await queryClient.resetQueries();
        expect(data()).toEqual([undefined, undefined]);
        expect(shared?.getCurrentResult().data).toBeUndefined();
      } finally {
        stopShared?.();
        for (const unsubscribe of unsubs) unsubscribe();
      }
    },
  );

  it.each(['logout', 'identity-change', 'clear'] as const)(
    'does not reapply token initialData when React updates observer options after %s',
    (reason) => {
      vi.stubGlobal('fetch', async () => new Response(null, { status: 403 }));
      const initialData = vi.fn(() => ({
        accessToken: 'alice',
        expiresAt: Date.now() / 1000 + 600,
      }));
      const render = () => {
        useAccessToken({ initialData, staleTime: Infinity });
        return harness.lastQueryOptions as QueryObserverOptions;
      };
      const first = render();
      const observer = new QueryObserver(queryClient, first);
      const unsubscribe = observer.subscribe(() => {});
      expect(observer.getCurrentResult().data).toMatchObject({
        accessToken: 'alice',
      });
      notifyAuthStateChange(
        reason,
        reason === 'identity-change' ? 'bob' : null,
      );
      const rerendered = render();
      try {
        for (const options of [first, rerendered]) {
          observer.getOptimisticResult(
            queryClient.defaultQueryOptions(options),
          );
          observer.setOptions(options);
          expect(observer.getCurrentResult().data).toBeUndefined();
        }
        expect(initialData).toHaveBeenCalledTimes(1);
      } finally {
        unsubscribe();
      }
    },
  );

  it('never restores previous account initialData on identity-change during a slow or failing refetch', async () => {
    const now = Math.floor(Date.now() / 1000);
    let resolveUserBFetch!: (value: unknown) => void;
    const fetchMock = vi.fn(
      () =>
        new Promise((resolve) => {
          resolveUserBFetch = resolve;
        }),
    );
    vi.stubGlobal('fetch', fetchMock);

    useAccessToken({
      initialData: {
        accessToken: 'user-a-initial-token',
        expiresAt: now + 300,
      },
      staleTime: Number.POSITIVE_INFINITY,
      retry: false,
    });
    const tokenObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsub = tokenObs.subscribe(() => {});

    expect(tokenObs.getCurrentResult().data?.accessToken).toBe(
      'user-a-initial-token',
    );
    expect(fetchMock).toHaveBeenCalledTimes(0);

    // Account switches to B while B's refetch is still pending.
    notifyAuthStateChange('identity-change', 'user_b');

    // User A's initialData MUST NOT be exposed while B's fetch is in flight.
    expect(tokenObs.getCurrentResult().data).toBeUndefined();
    await vi.waitFor(() => {
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });
    expect(tokenObs.getCurrentResult().data).toBeUndefined();

    // User B's request fails with 403 — User A's initialData must STILL not come back.
    resolveUserBFetch({
      ok: false,
      status: 403,
      json: async () => ({
        error: 'ERR_FORBIDDEN',
        error_description: 'Forbidden.',
      }),
    });

    await vi.waitFor(() => {
      expect(tokenObs.getCurrentResult().status).toBe('error');
    });
    expect(tokenObs.getCurrentResult().data).toBeUndefined();
    expect(
      (tokenObs.getCurrentResult().error as FetchAccessTokenError).status,
    ).toBe(403);

    unsub();
  });

  it('uses TanStack canonical queryHash for key-order-independent deduplication, custom queryKeyHashFn, and clean channel teardown', async () => {
    const now = Math.floor(Date.now() / 1000);
    let activeChannels = 0;
    let closedChannels = 0;

    class TrackedChannel {
      onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
      constructor(readonly name: string) {
        activeChannels += 1;
      }
      postMessage() {}
      close() {
        closedChannels += 1;
      }
    }
    vi.stubGlobal('BroadcastChannel', TrackedChannel);

    let fetchCount = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        fetchCount += 1;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            accessToken: `tok-${fetchCount}`,
            expiresAt: now + 300,
          }),
        };
      }),
    );

    // Two hooks with equivalent object keys in different property insertion order.
    useAccessToken({
      queryKey: ['token', { a: 1, b: 2 }] as unknown as readonly [
        'mondo-auth',
        'access-token',
        string,
        string | undefined,
        boolean | undefined,
        number | undefined,
        string | undefined,
      ],
      staleTime: Number.POSITIVE_INFINITY,
    });
    const obs1 = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsub1 = obs1.subscribe(() => {});

    useAccessToken({
      queryKey: ['token', { b: 2, a: 1 }] as unknown as readonly [
        'mondo-auth',
        'access-token',
        string,
        string | undefined,
        boolean | undefined,
        number | undefined,
        string | undefined,
      ],
      staleTime: Number.POSITIVE_INFINITY,
    });
    const obs2 = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsub2 = obs2.subscribe(() => {});

    await vi.waitFor(() => {
      expect(obs1.getCurrentResult().data?.accessToken).toBe('tok-1');
      expect(obs2.getCurrentResult().data?.accessToken).toBe('tok-1');
    });
    expect(fetchCount).toBe(1);

    // One identity change must trigger exactly ONE refetch (total = 2), not two!
    notifyAuthStateChange('identity-change', 'user_b');
    await vi.waitFor(() => {
      expect(obs1.getCurrentResult().data?.accessToken).toBe('tok-2');
      expect(obs2.getCurrentResult().data?.accessToken).toBe('tok-2');
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(fetchCount).toBe(2);

    // Custom queryKeyHashFn must also invalidate once and tear down cleanly.
    let customFetches = 0;
    const customHashFn = (key: readonly unknown[]) =>
      `custom:${String(key[0])}`;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url === '/auth/custom-token') {
          customFetches += 1;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              accessToken: `custom-tok-${customFetches}`,
              expiresAt: now + 300,
            }),
          };
        }
        fetchCount += 1;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            accessToken: `tok-${fetchCount}`,
            expiresAt: now + 300,
          }),
        };
      }),
    );

    useAccessToken({
      route: '/auth/custom-token',
      queryKey: ['custom-resource', { v: 1 }] as unknown as readonly [
        'mondo-auth',
        'access-token',
        string,
        string | undefined,
        boolean | undefined,
        number | undefined,
        string | undefined,
      ],
      queryKeyHashFn: customHashFn,
      staleTime: Number.POSITIVE_INFINITY,
    });
    const customObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsubCustom = customObs.subscribe(() => {});

    await vi.waitFor(() => {
      expect(customObs.getCurrentResult().data?.accessToken).toBe(
        'custom-tok-1',
      );
    });

    notifyAuthStateChange('identity-change', 'user_c');
    await vi.waitFor(() => {
      expect(customObs.getCurrentResult().data?.accessToken).toBe(
        'custom-tok-2',
      );
    });
    expect(customFetches).toBe(2);

    // Clearing the cache must remove every tracked queryHash and close the channel.
    unsubCustom();
    unsub2();
    unsub1();
    unmountHooks();
    queryClient.clear();
    expect(activeChannels).toBeGreaterThan(0);
    expect(closedChannels).toBe(activeChannels);
  });

  it('rejects standalone fetchAccessToken when a remote BroadcastChannel sends logout with no pre-existing subscribers', async () => {
    const now = Math.floor(Date.now() / 1000);
    const peers: Array<{
      name: string;
      onmessage: ((event: MessageEvent<unknown>) => void) | null;
      closed: boolean;
    }> = [];
    let closedCount = 0;

    class StandalonePeerChannel {
      onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
      closed = false;
      constructor(readonly name: string) {
        peers.push(this);
      }
      postMessage(data: unknown) {
        for (const peer of peers) {
          if (peer !== this && !peer.closed && peer.name === this.name) {
            peer.onmessage?.({ data } as MessageEvent<unknown>);
          }
        }
      }
      close() {
        if (!this.closed) {
          this.closed = true;
          closedCount += 1;
        }
      }
    }
    vi.stubGlobal('BroadcastChannel', StandalonePeerChannel);

    let resolveTokenFetch!: (value: unknown) => void;
    vi.stubGlobal(
      'fetch',
      vi.fn(
        () =>
          new Promise((resolve) => {
            resolveTokenFetch = resolve;
          }),
      ),
    );

    // No hooks or AccessTokenProvider subscribed in this tab.
    const { fetchAccessToken } = await import('./access-token');
    const pendingToken = fetchAccessToken();

    // Another tab broadcasts logout over BroadcastChannel while fetch is in flight.
    const remoteTab = new StandalonePeerChannel(AUTH_SYNC_CHANNEL_NAME);
    remoteTab.postMessage({
      reason: 'logout',
      subject: null,
      timestamp: Date.now(),
      nonce: 'remote-standalone-logout-1',
    });

    // Late 200 response for outgoing account must be rejected, not returned.
    resolveTokenFetch({
      ok: true,
      status: 200,
      json: async () => ({
        accessToken: 'outgoing-account-token',
        expiresAt: now + 300,
      }),
    });

    await expect(pendingToken).rejects.toMatchObject({
      rawError: 'ERR_AUTH_STATE_CHANGED',
    });

    remoteTab.close();
    // Temporary channel opened for standalone fetch must be closed in finally.
    expect(closedCount).toBe(peers.length);
  });

  it('settles profile 401 sign-out cleanly without CancelledError and keeps slow identity-change refetches pending', async () => {
    // Part 1: Signed-in profile refetches /auth/session and receives 401.
    let sessionCall = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        sessionCall += 1;
        if (sessionCall === 1) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ user: { tnt: 't1', sub: 'user_a' } }),
          };
        }
        return {
          ok: false,
          status: 401,
          json: async () => ({ error: 'SessionNotFound' }),
        };
      }),
    );

    useUserProfile({ retry: false });
    const profileObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        UserProfile<Record<string, unknown>> | null,
        Error,
        UserProfile<Record<string, unknown>> | undefined
      >,
    );
    const unsubProfile = profileObs.subscribe(() => {});

    await vi.waitFor(() => {
      expect(profileObs.getCurrentResult().data?.sub).toBe('user_a');
    });

    await profileObs.refetch();
    // Wait for any asynchronous cancellation microtasks to settle.
    await new Promise((resolve) => setTimeout(resolve, 25));

    expect(profileObs.getCurrentResult().status).toBe('success');
    expect(profileObs.getCurrentResult().fetchStatus).toBe('idle');
    expect(profileObs.getCurrentResult().error).toBeNull();
    expect(profileObs.getCurrentResult().data).toBeUndefined();

    unsubProfile();
    queryClient.clear();
    resetTrackedUserSubject();

    // Part 2: Slow in-flight profile refetch superseded by slow identity-change refetch.
    let phase = 0;
    let resolveStaleRefetch!: (value: unknown) => void;
    let resolveUserBRefetch!: (value: unknown) => void;
    vi.stubGlobal(
      'fetch',
      vi.fn(() => {
        phase += 1;
        if (phase === 1) {
          return Promise.resolve({
            ok: true,
            status: 200,
            json: async () => ({ user: { tnt: 't1', sub: 'user_a' } }),
          });
        }
        if (phase === 2) {
          return new Promise((resolve) => {
            resolveStaleRefetch = resolve;
          });
        }
        return new Promise((resolve) => {
          resolveUserBRefetch = resolve;
        });
      }),
    );

    useUserProfile({ retry: false, staleTime: Number.POSITIVE_INFINITY });
    const slowObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        UserProfile<Record<string, unknown>> | null,
        Error,
        UserProfile<Record<string, unknown>> | undefined
      >,
    );
    const unsubSlow = slowObs.subscribe(() => {});

    await vi.waitFor(() => {
      expect(slowObs.getCurrentResult().data?.sub).toBe('user_a');
    });

    // Start a slow refetch for user A, then switch identity to user B.
    const inFlightRefetch = slowObs.refetch();
    await vi.waitFor(() => {
      expect(phase).toBe(2);
    });

    notifyAuthStateChange('identity-change', 'user_b');

    await vi.waitFor(() => {
      expect(phase).toBe(3);
    });
    // Wait a tick while user B's refetch is still pending — silent cancel must
    // NOT overwrite the pending refetch with status: 'error' / fetchStatus: 'idle'.
    await new Promise((resolve) => setTimeout(resolve, 25));
    expect(slowObs.getCurrentResult().fetchStatus).toBe('fetching');
    expect(slowObs.getCurrentResult().error).toBeNull();
    expect(slowObs.getCurrentResult().data).toBeUndefined();

    resolveStaleRefetch({
      ok: true,
      status: 200,
      json: async () => ({ user: { tnt: 't1', sub: 'user_a' } }),
    });
    resolveUserBRefetch({
      ok: true,
      status: 200,
      json: async () => ({ user: { tnt: 't1', sub: 'user_b' } }),
    });

    await vi.waitFor(() => {
      expect(slowObs.getCurrentResult().data?.sub).toBe('user_b');
    });
    expect(slowObs.getCurrentResult().status).toBe('success');
    expect(slowObs.getCurrentResult().error).toBeNull();

    await inFlightRefetch.catch(() => {});
    unsubSlow();
  });

  it('honors explicit queryHash options on useUserProfile and useAccessToken for logout, identity-change, and cleanup', async () => {
    const now = Math.floor(Date.now() / 1000);
    let currentUser = 'user_a';
    let tokenCounter = 0;

    let openedChannels = 0;
    let closedChannels = 0;
    class HashTrackedChannel {
      onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
      constructor(readonly name: string) {
        openedChannels += 1;
      }
      postMessage() {}
      close() {
        closedChannels += 1;
      }
    }
    vi.stubGlobal('BroadcastChannel', HashTrackedChannel);

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url === '/auth/session') {
          return {
            ok: true,
            status: 200,
            json: async () => ({ user: { tnt: 't1', sub: currentUser } }),
          };
        }
        tokenCounter += 1;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            accessToken: `${currentUser}-token-${tokenCounter}`,
            expiresAt: now + 300,
          }),
        };
      }),
    );

    useUserProfile({
      queryHash: 'explicit-profile-hash',
      staleTime: Number.POSITIVE_INFINITY,
    });
    const profileObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        UserProfile<Record<string, unknown>> | null,
        Error,
        UserProfile<Record<string, unknown>> | undefined
      >,
    );
    const unsubProfile = profileObs.subscribe(() => {});

    useAccessToken({
      queryHash: 'explicit-token-hash',
      staleTime: Number.POSITIVE_INFINITY,
    });
    const tokenObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsubToken = tokenObs.subscribe(() => {});

    await vi.waitFor(() => {
      expect(profileObs.getCurrentResult().data?.sub).toBe('user_a');
      expect(tokenObs.getCurrentResult().data?.accessToken).toBe(
        'user_a-token-1',
      );
    });

    // Logout must clear BOTH observers registered with explicit queryHash.
    notifyAuthStateChange('logout', null);
    expect(profileObs.getCurrentResult().data).toBeUndefined();
    expect(tokenObs.getCurrentResult().data).toBeUndefined();

    // Identity-change must refetch BOTH observers registered with explicit queryHash.
    currentUser = 'user_b';
    notifyAuthStateChange('identity-change', 'user_b');
    await vi.waitFor(() => {
      expect(profileObs.getCurrentResult().data?.sub).toBe('user_b');
      expect(tokenObs.getCurrentResult().data?.accessToken).toBe(
        'user_b-token-2',
      );
    });

    unsubToken();
    unsubProfile();
    unmountHooks();
    queryClient.clear();
    expect(openedChannels).toBeGreaterThan(0);
    expect(closedChannels).toBe(openedChannels);
  });

  it('prevents QueryCache.onFocus() refetches from restoring outgoing account data during a delayed logout', async () => {
    const now = Math.floor(Date.now() / 1000);
    const peers: Array<{
      name: string;
      onmessage: ((event: MessageEvent<unknown>) => void) | null;
      closed: boolean;
    }> = [];

    class FocusTestChannel {
      onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
      closed = false;
      constructor(readonly name: string) {
        peers.push(this);
      }
      postMessage(data: unknown) {
        for (const peer of peers) {
          if (peer !== this && !peer.closed && peer.name === this.name) {
            peer.onmessage?.({ data } as MessageEvent<unknown>);
          }
        }
      }
      close() {
        this.closed = true;
      }
    }
    vi.stubGlobal('BroadcastChannel', FocusTestChannel);

    let serverLoggedOut = false;
    let currentUser: { tnt: string; sub: string; email: string } | null = {
      tnt: 't1',
      sub: 'user_a',
      email: 'alice@example.com',
    };
    let currentToken: string | null = 'token-user-a';

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url === '/auth/session') {
          if (serverLoggedOut || !currentUser) {
            return {
              ok: false,
              status: 401,
              json: async () => ({ error: 'SessionNotFound' }),
            };
          }
          return {
            ok: true,
            status: 200,
            json: async () => ({ user: currentUser }),
          };
        }
        if (serverLoggedOut || !currentToken) {
          return {
            ok: false,
            status: 401,
            json: async () => ({
              error: 'ERR_MISSING_SESSION',
              error_description: 'A session is required.',
            }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            accessToken: currentToken,
            expiresAt: now + 300,
          }),
        };
      }),
    );

    useUserProfile({ retry: false });
    const profileObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        UserProfile<Record<string, unknown>> | null,
        Error,
        UserProfile<Record<string, unknown>> | undefined
      >,
    );
    const unsubProfile = profileObs.subscribe(() => {});

    useAccessToken({ retry: false });
    const tokenObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsubToken = tokenObs.subscribe(() => {});

    await vi.waitFor(() => {
      expect(profileObs.getCurrentResult().data?.sub).toBe('user_a');
      expect(tokenObs.getCurrentResult().data?.accessToken).toBe(
        'token-user-a',
      );
    });

    // Another tab broadcasts logout BEFORE the server logout POST clears cookies.
    const otherTab = new FocusTestChannel(AUTH_SYNC_CHANNEL_NAME);
    otherTab.postMessage({
      reason: 'logout',
      subject: null,
      timestamp: Date.now(),
      nonce: 'focus-logout-nonce-1',
    });

    expect(profileObs.getCurrentResult().data).toBeUndefined();
    expect(tokenObs.getCurrentResult().data).toBeUndefined();

    // User focuses this tab BEFORE the server logout POST completes (server still
    // responds 200 for user_a). Neither observer may restore user_a's credentials.
    queryClient.getQueryCache().onFocus();
    await new Promise((resolve) => setTimeout(resolve, 30));

    expect(profileObs.getCurrentResult().data).toBeUndefined();
    expect(tokenObs.getCurrentResult().data).toBeUndefined();

    // Logout POST now completes on the server; values stay cleared and a 401
    // confirms sign-out so a later fresh login succeeds cleanly.
    serverLoggedOut = true;
    await profileObs.refetch();
    expect(profileObs.getCurrentResult().status).toBe('success');
    expect(profileObs.getCurrentResult().data).toBeUndefined();

    // User later signs back in cleanly.
    serverLoggedOut = false;
    currentUser = { tnt: 't1', sub: 'user_a', email: 'alice@example.com' };
    currentToken = 'fresh-login-token';
    await profileObs.refetch();
    await tokenObs.refetch();
    expect(profileObs.getCurrentResult().data?.sub).toBe('user_a');
    expect(tokenObs.getCurrentResult().data?.accessToken).toBe(
      'fresh-login-token',
    );

    otherTab.close();
    unsubToken();
    unsubProfile();
  });

  it('clears cached tokens on first /auth/session 401 while keeping 403 projection refusals separate', async () => {
    const now = Math.floor(Date.now() / 1000);
    let sessionStatus = 403;
    let tokenAvailable = true;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url === '/auth/session') {
          return {
            ok: false,
            status: sessionStatus,
            json: async () => ({
              error: sessionStatus === 401 ? 'SessionNotFound' : 'Forbidden',
            }),
          };
        }
        if (tokenAvailable) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              accessToken: 'cached-before-profile',
              expiresAt: now + 300,
            }),
          };
        }
        return {
          ok: false,
          status: 401,
          json: async () => ({
            error: 'ERR_MISSING_SESSION',
            error_description: 'A session is required.',
          }),
        };
      }),
    );

    const events: string[] = [];
    const unsubEvents = subscribeAuthStateChange((e) => events.push(e.reason));

    // Acquire tokens BEFORE any profile has ever been loaded.
    const provider = createAccessTokenProvider();
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'cached-before-profile',
    });

    useAccessToken({ retry: false, staleTime: Number.POSITIVE_INFINITY });
    const tokenObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsubToken = tokenObs.subscribe(() => {});
    await vi.waitFor(() => {
      expect(tokenObs.getCurrentResult().data?.accessToken).toBe(
        'cached-before-profile',
      );
    });

    // First /auth/session returns 403 (projection refusal): must NOT terminate tokens.
    useUserProfile({ retry: false });
    const profileObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        UserProfile<Record<string, unknown>> | null,
        Error,
        UserProfile<Record<string, unknown>> | undefined
      >,
    );
    const unsubProfile = profileObs.subscribe(() => {});

    await vi.waitFor(() => {
      expect(profileObs.getCurrentResult().status).toBe('success');
    });
    expect(profileObs.getCurrentResult().data).toBeUndefined();
    expect(events).toEqual([]);
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'cached-before-profile',
    });
    expect(tokenObs.getCurrentResult().data?.accessToken).toBe(
      'cached-before-profile',
    );

    // Now /auth/session returns 401 (definitive missing session) even though no
    // profile was ever loaded: MUST clear provider cache AND mounted useAccessToken!
    sessionStatus = 401;
    tokenAvailable = false;
    await profileObs.refetch();
    await new Promise((resolve) => setTimeout(resolve, 20));

    expect(profileObs.getCurrentResult().status).toBe('success');
    expect(profileObs.getCurrentResult().error).toBeNull();
    expect(profileObs.getCurrentResult().data).toBeUndefined();
    expect(tokenObs.getCurrentResult().data).toBeUndefined();
    expect(events).toEqual(['logout']);

    // Repeated 401 is deduplicated (still only one 'logout' event).
    await profileObs.refetch();
    expect(events).toEqual(['logout']);

    // Imperative provider must not serve the stale cached token; it must hit the server.
    await expect(provider.getAccessToken()).rejects.toThrow(
      'A session is required.',
    );

    unsubProfile();
    unsubToken();
    unsubEvents();
    provider.dispose();
  });

  it.each(['session-first', 'token-first'] as const)(
    'rejects a deferred focus token 200 started during pending logout (%s)',
    async (order) => {
      const now = Math.floor(Date.now() / 1000);
      let phase: 'initial' | 'focus' = 'initial';
      let resolveDeferredSession!: (value: unknown) => void;
      let resolveDeferredToken!: (value: unknown) => void;

      vi.stubGlobal(
        'fetch',
        vi.fn((url: string) => {
          if (phase === 'initial') {
            if (url === '/auth/session') {
              return Promise.resolve({
                ok: true,
                status: 200,
                json: async () => ({ user: { tnt: 't1', sub: 'user_a' } }),
              });
            }
            return Promise.resolve({
              ok: true,
              status: 200,
              json: async () => ({
                accessToken: 'outgoing-token',
                expiresAt: now + 300,
              }),
            });
          }

          if (url === '/auth/session') {
            return new Promise((resolve) => {
              resolveDeferredSession = resolve;
            });
          }
          return new Promise((resolve) => {
            resolveDeferredToken = resolve;
          });
        }),
      );

      useUserProfile({ retry: false });
      const profileObs = new QueryObserver(
        queryClient,
        harness.lastQueryOptions as QueryObserverOptions<
          UserProfile<Record<string, unknown>> | null,
          Error,
          UserProfile<Record<string, unknown>> | undefined
        >,
      );
      const unsubProfile = profileObs.subscribe(() => {});

      useAccessToken({ retry: false });
      const tokenObs = new QueryObserver(
        queryClient,
        harness.lastQueryOptions as QueryObserverOptions<
          AccessTokenResult,
          Error,
          AccessTokenResult
        >,
      );
      const unsubToken = tokenObs.subscribe(() => {});

      await vi.waitFor(() => {
        expect(profileObs.getCurrentResult().data?.sub).toBe('user_a');
        expect(tokenObs.getCurrentResult().data?.accessToken).toBe(
          'outgoing-token',
        );
      });

      // Logout starts, then focus refetches BOTH queries while old cookies are still valid.
      phase = 'focus';
      onLogoutFormSubmit();
      expect(profileObs.getCurrentResult().data).toBeUndefined();
      expect(tokenObs.getCurrentResult().data).toBeUndefined();

      queryClient.getQueryCache().onFocus();
      await vi.waitFor(() => {
        expect(resolveDeferredSession).toBeTypeOf('function');
        expect(resolveDeferredToken).toBeTypeOf('function');
      });

      if (order === 'session-first') {
        // /auth/session confirms 401 BEFORE the delayed 200 token response resolves.
        resolveDeferredSession({
          ok: false,
          status: 401,
          json: async () => ({ error: 'SessionNotFound' }),
        });
        await new Promise((resolve) => setTimeout(resolve, 15));

        resolveDeferredToken({
          ok: true,
          status: 200,
          json: async () => ({
            accessToken: 'outgoing-token',
            expiresAt: now + 300,
          }),
        });
      } else {
        // Delayed 200 token response resolves BEFORE /auth/session confirms 401.
        resolveDeferredToken({
          ok: true,
          status: 200,
          json: async () => ({
            accessToken: 'outgoing-token',
            expiresAt: now + 300,
          }),
        });
        await new Promise((resolve) => setTimeout(resolve, 15));

        resolveDeferredSession({
          ok: false,
          status: 401,
          json: async () => ({ error: 'SessionNotFound' }),
        });
      }

      await new Promise((resolve) => setTimeout(resolve, 25));

      // Neither response order may restore the outgoing account's profile or token!
      expect(profileObs.getCurrentResult().data).toBeUndefined();
      expect(tokenObs.getCurrentResult().data).toBeUndefined();

      unsubToken();
      unsubProfile();
    },
  );

  it('keeps logout pending when a forced refresh returns ERR_INVALID_REFRESH_TOKEN so a same-subject profile 200 is still suppressed', async () => {
    const now = Math.floor(Date.now() / 1000);
    let tokenPhase: 'initial' | 'refresh-rejected' = 'initial';

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url === '/auth/session') {
          return {
            ok: true,
            status: 200,
            json: async () => ({ user: { tnt: 't1', sub: 'user_a' } }),
          };
        }
        if (tokenPhase === 'initial') {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              accessToken: 'initial-token',
              expiresAt: now + 300,
            }),
          };
        }
        return {
          ok: false,
          status: 401,
          json: async () => ({
            error: 'ERR_INVALID_REFRESH_TOKEN',
            error_description: 'Refresh token revoked.',
          }),
        };
      }),
    );

    useUserProfile({ retry: false });
    const profileObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        UserProfile<Record<string, unknown>> | null,
        Error,
        UserProfile<Record<string, unknown>> | undefined
      >,
    );
    const unsubProfile = profileObs.subscribe(() => {});

    useAccessToken({ refresh: true, retry: false });
    const tokenObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsubToken = tokenObs.subscribe(() => {});

    await vi.waitFor(() => {
      expect(profileObs.getCurrentResult().data?.sub).toBe('user_a');
      expect(tokenObs.getCurrentResult().data?.accessToken).toBe(
        'initial-token',
      );
    });

    // Form logout starts (logout POST still pending on server).
    tokenPhase = 'refresh-rejected';
    onLogoutFormSubmit();
    expect(profileObs.getCurrentResult().data).toBeUndefined();
    expect(tokenObs.getCurrentResult().data).toBeUndefined();

    // Forced-refresh token query gets 401 ERR_INVALID_REFRESH_TOKEN (local session
    // cookie still present!). This must NOT clear pending logout protection.
    await tokenObs.refetch();
    expect(tokenObs.getCurrentResult().status).toBe('error');
    expect(
      (tokenObs.getCurrentResult().error as FetchAccessTokenError).rawError,
    ).toBe('ERR_INVALID_REFRESH_TOKEN');

    // Refetching /auth/session before logout POST completes STILL returns 200 user_a,
    // which must remain suppressed!
    await profileObs.refetch();
    expect(profileObs.getCurrentResult().data).toBeUndefined();

    unsubToken();
    unsubProfile();
  });

  it('clears cached tokens on an explicit signed-out 200 { user: null } response while preserving transformed profiles without sub', async () => {
    const now = Math.floor(Date.now() / 1000);
    let sessionBody: unknown = { tnt: 'tenant-only' };
    let tokenAvailable = true;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url === '/auth/session') {
          return {
            ok: true,
            status: 200,
            json: async () => sessionBody,
          };
        }
        if (tokenAvailable) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              accessToken: 'preloaded-token',
              expiresAt: now + 300,
            }),
          };
        }
        return {
          ok: false,
          status: 401,
          json: async () => ({
            error: 'ERR_MISSING_SESSION',
            error_description: 'A session is required.',
          }),
        };
      }),
    );

    const provider = createAccessTokenProvider();
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'preloaded-token',
    });

    useAccessToken({ retry: false, staleTime: Number.POSITIVE_INFINITY });
    const tokenObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsubToken = tokenObs.subscribe(() => {});
    await vi.waitFor(() => {
      expect(tokenObs.getCurrentResult().data?.accessToken).toBe(
        'preloaded-token',
      );
    });

    // Valid transformed profile without `sub` must NOT clear cached tokens.
    useUserProfile({ retry: false });
    const profileObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        UserProfile<Record<string, unknown>> | null,
        Error,
        UserProfile<Record<string, unknown>> | undefined
      >,
    );
    const unsubProfile = profileObs.subscribe(() => {});
    await vi.waitFor(() => {
      expect(profileObs.getCurrentResult().data).toEqual({
        tnt: 'tenant-only',
      });
    });
    expect(tokenObs.getCurrentResult().data?.accessToken).toBe(
      'preloaded-token',
    );
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'preloaded-token',
    });

    // Reset tracker so `{ user: null }` is tested even before any profile loads.
    unsubProfile();
    queryClient.removeQueries({
      queryKey: ['mondo-auth', 'user-profile', '/auth/session'],
      exact: true,
    });
    resetTrackedUserSubject();

    // First profile request returns explicit signed-out `200 { user: null }`.
    sessionBody = { user: null };
    tokenAvailable = false;
    useUserProfile({ retry: false });
    const signedOutProfileObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        UserProfile<Record<string, unknown>> | null,
        Error,
        UserProfile<Record<string, unknown>> | undefined
      >,
    );
    const unsubSignedOut = signedOutProfileObs.subscribe(() => {});

    await vi.waitFor(() => {
      expect(signedOutProfileObs.getCurrentResult().status).toBe('success');
      expect(tokenObs.getCurrentResult().data).toBeUndefined();
    });
    expect(signedOutProfileObs.getCurrentResult().data).toBeUndefined();
    expect(signedOutProfileObs.getCurrentResult().error).toBeNull();
    await expect(provider.getAccessToken()).rejects.toThrow(
      'A session is required.',
    );

    unsubSignedOut();
    unsubToken();
    provider.dispose();
  });

  it('honors notifyAuthStateChange("clear") consistently across AccessTokenProvider and mounted TanStack Query hooks without initiating logout', async () => {
    const now = Math.floor(Date.now() / 1000);
    let profileVersion = 1;
    let tokenVersion = 1;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url === '/auth/session') {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              user: {
                tnt: 't1',
                sub: 'user_a',
                email: `alice-v${profileVersion}@example.com`,
              },
            }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            accessToken: `token-v${tokenVersion}`,
            expiresAt: now + 300,
          }),
        };
      }),
    );

    const provider = createAccessTokenProvider();
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'token-v1',
    });

    useUserProfile({ staleTime: Number.POSITIVE_INFINITY, retry: false });
    const profileObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        UserProfile<Record<string, unknown>> | null,
        Error,
        UserProfile<Record<string, unknown>> | undefined
      >,
    );
    const unsubProfile = profileObs.subscribe(() => {});

    useAccessToken({ staleTime: Number.POSITIVE_INFINITY, retry: false });
    const tokenObs = new QueryObserver(
      queryClient,
      harness.lastQueryOptions as QueryObserverOptions<
        AccessTokenResult,
        Error,
        AccessTokenResult
      >,
    );
    const unsubToken = tokenObs.subscribe(() => {});

    await vi.waitFor(() => {
      expect(profileObs.getCurrentResult().data?.email).toBe(
        'alice-v1@example.com',
      );
      expect(tokenObs.getCurrentResult().data?.accessToken).toBe('token-v1');
    });

    // Clear all caches explicitly without initiating logout.
    profileVersion = 2;
    tokenVersion = 2;
    notifyAuthStateChange('clear');

    // Both mounted observers immediately drop stale cached values.
    expect(profileObs.getCurrentResult().data).toBeUndefined();
    expect(tokenObs.getCurrentResult().data).toBeUndefined();

    // Because `clear` did NOT initiate logout, subsequent fetches succeed immediately!
    await expect(provider.getAccessToken()).resolves.toMatchObject({
      accessToken: 'token-v2',
    });
    await profileObs.refetch();
    await tokenObs.refetch();
    expect(profileObs.getCurrentResult().data?.email).toBe(
      'alice-v2@example.com',
    );
    expect(tokenObs.getCurrentResult().data?.accessToken).toBe('token-v2');

    unsubToken();
    unsubProfile();
    provider.dispose();
  });

  it.each(['session-401', 'token-missing-session'] as const)(
    'invalidates an in-flight provider token request when a rejected refresh is followed by a confirmed missing session (%s)',
    async (trigger) => {
      const now = Math.floor(Date.now() / 1000);
      let resolveDeferredToken!: (value: unknown) => void;
      let tokenCall = 0;
      let sessionCall = 0;

      vi.stubGlobal(
        'fetch',
        vi.fn((url: string) => {
          if (url === '/auth/session') {
            sessionCall += 1;
            if (sessionCall === 1) {
              return Promise.resolve({
                ok: true,
                status: 200,
                json: async () => ({ user: { tnt: 't1', sub: 'user_a' } }),
              });
            }
            return Promise.resolve({
              ok: false,
              status: 401,
              json: async () => ({ error: 'SessionNotFound' }),
            });
          }

          tokenCall += 1;
          if (tokenCall === 1) {
            // Forced refresh rejected with ERR_INVALID_REFRESH_TOKEN.
            return Promise.resolve({
              ok: false,
              status: 401,
              json: async () => ({
                error: 'ERR_INVALID_REFRESH_TOKEN',
                error_description: 'Refresh token revoked.',
              }),
            });
          }
          if (tokenCall === 2) {
            // Normal provider.getAccessToken() delayed while session disappears.
            return new Promise((resolve) => {
              resolveDeferredToken = resolve;
            });
          }
          return Promise.resolve({
            ok: false,
            status: 401,
            json: async () => ({
              error: 'ERR_MISSING_SESSION',
              error_description: 'A session is required.',
            }),
          });
        }),
      );

      const { fetchAccessToken } = await import('./access-token');
      const { fetchUserProfile } = await import('./user');
      const provider = createAccessTokenProvider();

      // 1. Forced refresh returns 401 ERR_INVALID_REFRESH_TOKEN (sets refresh latch).
      await expect(fetchAccessToken({ refresh: true })).rejects.toMatchObject({
        status: 401,
        rawError: 'ERR_INVALID_REFRESH_TOKEN',
      });

      // 2. Same profile still succeeds (local session cookie still valid).
      await expect(fetchUserProfile()).resolves.toMatchObject({
        sub: 'user_a',
      });

      // 3. Start a normal provider.getAccessToken() and hold its 200 response.
      const pendingToken = provider.getAccessToken();
      await vi.waitFor(() => {
        expect(resolveDeferredToken).toBeTypeOf('function');
      });

      // 4. First confirmed missing session arrives BEFORE the delayed 200 resolves.
      const events: string[] = [];
      const unsub = subscribeAuthStateChange((e) => events.push(e.reason));
      if (trigger === 'session-401') {
        await expect(fetchUserProfile()).resolves.toBeUndefined();
      } else {
        await expect(
          fetchAccessToken({ scopes: ['other'] }),
        ).rejects.toMatchObject({
          status: 401,
          rawError: 'ERR_MISSING_SESSION',
        });
      }
      expect(events).toEqual(['logout']);

      // 5. Release the delayed 200 -> MUST reject, NOT return or cache stale token!
      resolveDeferredToken({
        ok: true,
        status: 200,
        json: async () => ({
          accessToken: 'stale-token-after-401',
          expiresAt: now + 300,
        }),
      });
      await expect(pendingToken).rejects.toMatchObject({
        rawError: 'ERR_AUTH_STATE_CHANGED',
      });

      // 6. Next provider call must hit server (401) rather than returning cached token,
      // and repeated missing-session 401 is deduplicated (still only one event).
      await expect(provider.getAccessToken()).rejects.toMatchObject({
        status: 401,
        rawError: 'ERR_MISSING_SESSION',
      });
      expect(events).toEqual(['logout']);

      unsub();
      provider.dispose();
    },
  );

  it('discards an outgoing profile response started during pending logout even if it resolves after the logout timeout', async () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date('2026-01-01T00:00:00.000Z'));
      let resolveDelayedAlice!: (value: unknown) => void;
      let sessionCall = 0;

      vi.stubGlobal(
        'fetch',
        vi.fn(() => {
          sessionCall += 1;
          if (sessionCall === 1) {
            return Promise.resolve({
              ok: true,
              status: 200,
              json: async () => ({
                user: { tnt: 't1', sub: 'alice', email: 'alice@example.com' },
              }),
            });
          }
          return new Promise((resolve) => {
            resolveDelayedAlice = resolve;
          });
        }),
      );

      const { fetchUserProfile } = await import('./user');
      await expect(fetchUserProfile()).resolves.toMatchObject({
        sub: 'alice',
      });

      onLogoutFormSubmit();

      // Start profile fetch while logout is pending.
      const pendingProfile = fetchUserProfile();
      expect(resolveDelayedAlice).toBeTypeOf('function');

      // Advance clock past the 10,000 ms pending-logout window, then resolve Alice's delayed 200.
      vi.advanceTimersByTime(10_001);
      resolveDelayedAlice({
        ok: true,
        status: 200,
        json: async () => ({
          user: { tnt: 't1', sub: 'alice', email: 'alice@example.com' },
        }),
      });

      await expect(pendingProfile).resolves.toBeUndefined();
    } finally {
      vi.useRealTimers();
    }
  });

  it.each(['session-401', 'token-missing-session'] as const)(
    'preserves the distinction between cross-tab ERR_INVALID_REFRESH_TOKEN and a later confirmed missing session (%s)',
    async (trigger) => {
      const now = Math.floor(Date.now() / 1000);
      const channels: Array<{
        name: string;
        onmessage: ((event: MessageEvent<unknown>) => void) | null;
        closed: boolean;
      }> = [];
      const broadcastPayloads: unknown[] = [];

      class CrossTabChannel {
        onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
        closed = false;
        constructor(readonly name: string) {
          channels.push(this);
        }
        postMessage(data: unknown) {
          broadcastPayloads.push(data);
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

      // First verify what Tab A broadcasts when receiving 401 ERR_INVALID_REFRESH_TOKEN.
      vi.stubGlobal(
        'fetch',
        vi.fn(async () => ({
          ok: false,
          status: 401,
          json: async () => ({
            error: 'ERR_INVALID_REFRESH_TOKEN',
            error_description: 'Refresh token revoked.',
          }),
        })),
      );
      const { fetchAccessToken } = await import('./access-token');
      const { fetchUserProfile } = await import('./user');
      await expect(fetchAccessToken({ refresh: true })).rejects.toMatchObject({
        status: 401,
        rawError: 'ERR_INVALID_REFRESH_TOKEN',
      });
      const tabAPayload = broadcastPayloads.at(-1) as Record<string, unknown>;
      expect(tabAPayload).toMatchObject({
        reason: 'logout',
        subject: null,
        pending: false,
        sessionMissing: false,
      });

      // Reset module state to simulate Tab B receiving Tab A's exact broadcast payload.
      resetTrackedUserSubject();

      let resolveDeferredToken!: (value: unknown) => void;
      let sessionCall = 0;
      let tokenCall = 0;

      vi.stubGlobal(
        'fetch',
        vi.fn((url: string) => {
          if (url === '/auth/session') {
            sessionCall += 1;
            if (sessionCall === 1) {
              return Promise.resolve({
                ok: true,
                status: 200,
                json: async () => ({ user: { tnt: 't1', sub: 'user_a' } }),
              });
            }
            return Promise.resolve({
              ok: false,
              status: 401,
              json: async () => ({ error: 'SessionNotFound' }),
            });
          }

          tokenCall += 1;
          if (tokenCall === 1) {
            return new Promise((resolve) => {
              resolveDeferredToken = resolve;
            });
          }
          return Promise.resolve({
            ok: false,
            status: 401,
            json: async () => ({
              error: 'ERR_MISSING_SESSION',
              error_description: 'A session is required.',
            }),
          });
        }),
      );

      const provider = createAccessTokenProvider();
      const events: string[] = [];
      const unsub = subscribeAuthStateChange((e) => events.push(e.reason));

      // Deliver Tab A's ERR_INVALID_REFRESH_TOKEN payload to Tab B via BroadcastChannel.
      const remotePeer = new CrossTabChannel(AUTH_SYNC_CHANNEL_NAME);
      remotePeer.postMessage({
        ...tabAPayload,
        nonce: 'tab-a-refresh-rejection-nonce',
      });
      expect(events).toEqual(['logout']);

      // Tab B loads the same profile (local session cookie still exists) and starts a deferred token request.
      await expect(fetchUserProfile()).resolves.toMatchObject({
        sub: 'user_a',
      });
      const pendingToken = provider.getAccessToken();
      await vi.waitFor(() => {
        expect(resolveDeferredToken).toBeTypeOf('function');
      });

      // Now Tab B observes the first confirmed missing session BEFORE the delayed 200 resolves.
      if (trigger === 'session-401') {
        await expect(fetchUserProfile()).resolves.toBeUndefined();
      } else {
        await expect(
          fetchAccessToken({ scopes: ['other'] }),
        ).rejects.toMatchObject({
          status: 401,
          rawError: 'ERR_MISSING_SESSION',
        });
      }
      expect(events).toEqual(['logout', 'logout']);

      // Release delayed 200 -> MUST reject, NOT return or cache stale token!
      resolveDeferredToken({
        ok: true,
        status: 200,
        json: async () => ({
          accessToken: 'stale-tab-b-token',
          expiresAt: now + 300,
        }),
      });
      await expect(pendingToken).rejects.toMatchObject({
        rawError: 'ERR_AUTH_STATE_CHANGED',
      });

      // Next provider call hits server (401) and repeated missing-session is deduplicated.
      await expect(provider.getAccessToken()).rejects.toMatchObject({
        status: 401,
        rawError: 'ERR_MISSING_SESSION',
      });
      expect(events).toEqual(['logout', 'logout']);

      remotePeer.close();
      unsub();
      provider.dispose();
    },
  );

  it.each(['session-401', 'token-missing-session'] as const)(
    'invalidates an in-flight provider token request when an unconfirmed pending logout expires and is later followed by a confirmed missing session (%s)',
    async (trigger) => {
      vi.useFakeTimers();
      try {
        vi.setSystemTime(new Date('2026-01-01T00:00:00.000Z'));
        const now = Math.floor(Date.now() / 1000);
        let resolveDeferredToken!: (value: unknown) => void;
        let sessionCall = 0;
        let tokenCall = 0;

        vi.stubGlobal(
          'fetch',
          vi.fn((url: string) => {
            if (url === '/auth/session') {
              sessionCall += 1;
              if (sessionCall <= 2) {
                return Promise.resolve({
                  ok: true,
                  status: 200,
                  json: async () => ({ user: { tnt: 't1', sub: 'alice' } }),
                });
              }
              return Promise.resolve({
                ok: false,
                status: 401,
                json: async () => ({ error: 'SessionNotFound' }),
              });
            }

            tokenCall += 1;
            if (tokenCall === 1) {
              return new Promise((resolve) => {
                resolveDeferredToken = resolve;
              });
            }
            return Promise.resolve({
              ok: false,
              status: 401,
              json: async () => ({
                error: 'ERR_MISSING_SESSION',
                error_description: 'A session is required.',
              }),
            });
          }),
        );

        const { fetchAccessToken } = await import('./access-token');
        const { fetchUserProfile } = await import('./user');
        const provider = createAccessTokenProvider();

        // 1. Load Alice, then trigger an unconfirmed logout form submission.
        await expect(fetchUserProfile()).resolves.toMatchObject({
          sub: 'alice',
        });
        onLogoutFormSubmit();

        // 2. Pending logout expires after 10s without server confirmation (e.g. cancelled/failed POST).
        vi.advanceTimersByTime(10_001);

        // 3. Load Alice again and start a deferred provider.getAccessToken() AFTER expiry.
        await expect(fetchUserProfile()).resolves.toMatchObject({
          sub: 'alice',
        });
        const pendingToken = provider.getAccessToken();
        expect(resolveDeferredToken).toBeTypeOf('function');

        // 4. First confirmed missing session arrives while the token request is still in flight.
        const events: string[] = [];
        const unsub = subscribeAuthStateChange((e) => events.push(e.reason));
        if (trigger === 'session-401') {
          await expect(fetchUserProfile()).resolves.toBeUndefined();
        } else {
          await expect(
            fetchAccessToken({ scopes: ['other'] }),
          ).rejects.toMatchObject({
            status: 401,
            rawError: 'ERR_MISSING_SESSION',
          });
        }
        expect(events).toEqual(['logout']);

        // 5. Release delayed 200 -> MUST reject with ERR_AUTH_STATE_CHANGED!
        resolveDeferredToken({
          ok: true,
          status: 200,
          json: async () => ({
            accessToken: 'stale-token-after-expired-pending-logout',
            expiresAt: now + 300,
          }),
        });
        await expect(pendingToken).rejects.toMatchObject({
          rawError: 'ERR_AUTH_STATE_CHANGED',
        });

        // 6. Next provider call hits server (401) and repeated missing-session is deduplicated.
        await expect(provider.getAccessToken()).rejects.toMatchObject({
          status: 401,
          rawError: 'ERR_MISSING_SESSION',
        });
        expect(events).toEqual(['logout']);

        unsub();
        provider.dispose();
      } finally {
        vi.useRealTimers();
      }
    },
  );
});
