import type {
  Query,
  QueryClient,
  QueryKey,
  QueryKeyHashFunction,
} from '@tanstack/react-query';
import {
  type AuthStateChangeEvent,
  getAuthGeneration,
  identitiesDiffer,
  type ProfileIdentity,
  profileIdentity,
  rememberCachedIdentity,
  subscribeAuthCache,
} from './auth-sync';

export type AuthQueryKind = 'profile' | 'access-token';

type TrackedAuthQuery = {
  queryKey: QueryKey;
  queryHash: string;
  kind: AuthQueryKind;
  mounts: number;
};

type ClientAuthRegistry = {
  keys: Map<string, TrackedAuthQuery>;
  unsubscribeAuth?: () => void;
  unsubscribeCache?: () => void;
  readProfile?: (identity: ProfileIdentity) => ProfileIdentity | undefined;
};

const registries = new WeakMap<QueryClient, ClientAuthRegistry>();
const guardedQueries = new WeakSet<Query>();
const profileReaders = new Set<
  NonNullable<ClientAuthRegistry['readProfile']>
>();

/**
 * Seed a new auth query as current data only. TanStack snapshots initialData
 * for resetQueries(), including defaults registered on the client. Both the
 * cache entry and the observer must therefore start with initialData disabled.
 */
export function seedAuthQuery(
  client: QueryClient,
  queryKey: QueryKey,
  queryHash: string,
  options: {
    initialData?: unknown;
    initialDataUpdatedAt?: number | (() => number | undefined);
    gcTime?: number;
  },
): void {
  const cache = client.getQueryCache?.();
  if (!cache) return;
  // A QueryClient can have been hydrated before its first auth hook, even
  // before a logout reported by a standalone request. Only the page's initial
  // generation can safely bootstrap from unversioned data.
  const existing = cache.get(queryHash);
  if (getAuthGeneration() !== 0) {
    if (existing && guardedQueries.has(existing)) return;
    // An unregistered key may have hydrated before or after invalidation.
    // Adopt it only as an empty query. Never cancel unrelated application
    // queries until an auth hook actually claims the key.
    const query =
      existing ??
      cache.build<unknown>(client, {
        ...options,
        queryKey,
        queryHash,
        initialData: undefined,
      });
    adoptAfterInvalidation(query);
    return;
  }
  if (existing) {
    // Hydration and setQueryData can create a query with its own initialData
    // before the first hook runs. Keep the current state, but rebuild an idle
    // preload without its reset snapshot. Never detach a live observer or
    // interrupt a pending fetch.
    if (
      (existing.options.initialData !== undefined ||
        existing.resetState?.data !== undefined) &&
      existing.getObserversCount() === 0 &&
      existing.state.fetchStatus === 'idle'
    ) {
      cache.remove(existing);
      cache.build(
        client,
        { ...existing.options, queryKey, queryHash, initialData: undefined },
        existing.state,
      );
    }
    return;
  }
  const defaults = client.defaultQueryOptions({
    ...options,
    queryKey,
    queryHash,
  });
  const { initialData, initialDataUpdatedAt } = defaults;
  if (initialData === undefined) return;
  const data = typeof initialData === 'function' ? initialData() : initialData;
  if (data === undefined) return;
  const updatedAt =
    typeof initialDataUpdatedAt === 'function'
      ? initialDataUpdatedAt()
      : initialDataUpdatedAt;
  const query = cache.build(client, { ...defaults, initialData: undefined });
  query.setState({
    data,
    dataUpdatedAt: updatedAt ?? Date.now(),
    status: 'success',
  });
}

// Imperative fetches have no query key. Check the same raw profiles that
// mounted observers and future remounts can still read, including hydration.
export function differentCachedIdentity(
  identity: ProfileIdentity,
): ProfileIdentity | undefined {
  for (const read of profileReaders) {
    const cached = read(identity);
    if (cached) return cached;
  }
  return undefined;
}

/**
 * Resolves the canonical TanStack Query hash for a query key, honoring both
 * per-query and `QueryClient`-level `queryKeyHashFn` overrides as well as
 * TanStack Query's key-order-independent default hashing.
 */
export function resolveQueryHash<TQueryKey extends QueryKey = QueryKey>(
  queryClient: QueryClient,
  queryKey: TQueryKey,
  options?: {
    queryKeyHashFn?: QueryKeyHashFunction<TQueryKey>;
    queryHash?: string;
  },
): string {
  if (options?.queryHash) {
    return options.queryHash;
  }

  if (typeof queryClient.defaultQueryOptions === 'function') {
    const defaulted = queryClient.defaultQueryOptions({
      queryKey,
      ...(options?.queryKeyHashFn
        ? { queryKeyHashFn: options.queryKeyHashFn }
        : {}),
    });
    if (typeof defaulted.queryHash === 'string') {
      return defaulted.queryHash;
    }
  }

  if (options?.queryKeyHashFn) {
    return options.queryKeyHashFn(queryKey);
  }

  return canonicalSerializeKey(queryKey);
}

function canonicalSerializeKey(value: unknown): string {
  try {
    return JSON.stringify(value, (_, item: unknown) => {
      if (isPlainObject(item)) {
        const sorted: Record<string, unknown> = {};
        for (const key of Object.keys(item).sort()) {
          sorted[key] = item[key];
        }
        return sorted;
      }
      return item;
    });
  } catch {
    return String(value);
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Registers an auth query (`useUserProfile` or `useAccessToken`) with a single
 * per-`QueryClient` coordinator keyed by TanStack Query's canonical `queryHash`.
 *
 * Track each key while it has a mounted hook or a cached query:
 * - Multiple mounted hooks sharing a TanStack query identity (including object
 *   keys with different property insertion orders or custom hash functions)
 *   invalidate it only once per auth event.
 * - Cached queries whose components have unmounted are still removed on logout
 *   or account switch so remounts (even with `staleTime: Infinity`) cannot
 *   reuse a previous account's credentials.
 * - Mounted disabled (`enabled: false`) observers stay attached and drop stale
 *   data immediately without being prematurely detached from the cache.
 * - `logout` cancels and clears without refetching (preserving the initiating
 *   query's terminal 401 error), whereas `identity-change` cancels, explicitly
 *   clears data (never restoring `initialData`), and refetches active observers
 *   once.
 */
export function registerAuthQuery(
  queryClient: QueryClient,
  queryKey: QueryKey,
  kind: AuthQueryKind,
  queryHash: string = resolveQueryHash(queryClient, queryKey),
): () => void {
  let registry = registries.get(queryClient);
  if (!registry) {
    registry = { keys: new Map() };
    registries.set(queryClient, registry);
  }

  const tracked = registry.keys.get(queryHash) ?? {
    queryKey,
    queryHash,
    kind,
    mounts: 0,
  };
  tracked.mounts += 1;
  registry.keys.set(queryHash, tracked);
  const query = queryClient.getQueryCache?.()?.get(queryHash);
  ensureSubscribed(queryClient, registry);
  if (kind === 'profile' && query) observeCachedProfile(queryClient, query);

  const activeRegistry = registry;
  return () => {
    tracked.mounts -= 1;
    if (!queryClient.getQueryCache?.()?.get(queryHash)) {
      forgetUnmountedQuery(activeRegistry, queryHash);
    }
  };
}

function observeCachedProfile(queryClient: QueryClient, query: Query): void {
  const identity = profileIdentity(query.state.data);
  if (!identity) return;
  rememberCachedIdentity(
    identity,
    { queryClient, queryHash: query.queryHash },
    () => {
      if (query.state.fetchStatus === 'idle') return;
      // The incoming identity came from the cache. An older background fetch
      // for this same key must not settle over it or revert to the old user.
      void query.cancel({ silent: true, revert: false });
      query.setState({ fetchStatus: 'idle' });
    },
  );
}

// Hydration can populate SDK keys before their components ever mount.
function trackPreload(registry: ClientAuthRegistry, query: Query) {
  const { queryHash, queryKey } = query;
  if (registry.keys.has(queryHash) || queryKey[0] !== 'mondo-auth') return;
  const name = queryKey[1];
  if (name !== 'access-token' && name !== 'user-profile') return;
  const kind = name === 'user-profile' ? 'profile' : 'access-token';
  const identity = kind === 'profile' && profileIdentity(query.state.data);
  if (identity) rememberCachedIdentity(identity);
  registry.keys.set(queryHash, { queryKey, queryHash, kind, mounts: 0 });
}

// A mounted observer can recreate its query after clear()/removeQueries()
// without rerunning the hook effect. Keep the registration across that gap.
function forgetUnmountedQuery(
  registry: ClientAuthRegistry,
  hash: string,
): void {
  if (registry.keys.get(hash)?.mounts) return;
  registry.keys.delete(hash);
  if (registry.keys.size === 0) detachRegistry(registry);
}

function ensureSubscribed(
  queryClient: QueryClient,
  registry: ClientAuthRegistry,
): void {
  if (!registry.unsubscribeAuth) {
    registry.unsubscribeAuth = subscribeAuthCache((event) => {
      handleAuthStateEvent(queryClient, registry, event);
    });
  }

  if (
    !registry.unsubscribeCache &&
    typeof queryClient.getQueryCache === 'function'
  ) {
    const cache = queryClient.getQueryCache();
    if (cache && typeof cache.subscribe === 'function') {
      const observeAdded = (query: Query) => {
        if (getAuthGeneration() === 0) {
          trackPreload(registry, query);
        } else if (registry.keys.get(query.queryHash)?.mounts) {
          // A mounted observer can reattach after clear()/removeQueries().
          // Hydration may have recreated the key before its next refetch.
          adoptAfterInvalidation(query);
        }
      };
      for (const query of cache.getAll()) observeAdded(query);
      registry.readProfile = (identity) => {
        for (const tracked of registry.keys.values()) {
          if (tracked.kind !== 'profile') continue;
          const cached = profileIdentity(
            cache.get(tracked.queryHash)?.state.data,
          );
          if (cached && identitiesDiffer(cached, identity)) return cached;
        }
        return undefined;
      };
      profileReaders.add(registry.readProfile);
      registry.unsubscribeCache = cache.subscribe((cacheEvent) => {
        if (cacheEvent.type === 'added') {
          observeAdded(cacheEvent.query);
          return;
        }
        if (cacheEvent.type === 'updated') {
          // A late snapshot or streamed result can populate an already
          // mounted profile without running the hook's query function.
          const { query, action } = cacheEvent;
          if (
            registry.keys.get(query.queryHash)?.kind === 'profile' &&
            (action.type === 'success' ||
              (action.type === 'setState' && 'data' in action.state))
          ) {
            observeCachedProfile(queryClient, query);
          }
          return;
        }
        if (cacheEvent.type !== 'removed') {
          return;
        }
        const { query } = cacheEvent;
        const tracked = registry.keys.get(query.queryHash);
        // Removal detaches the query from the cache, but mounted observers
        // continue to read its state until a render or refetch replaces it.
        if (tracked && query.getObserversCount() > 0) {
          if (tracked.kind === 'profile') clearProfileQueryState(query, true);
          else clearPendingQueryState(query);
        }
        forgetUnmountedQuery(registry, query.queryHash);
      });
    }
  }
}

function detachRegistry(registry: ClientAuthRegistry): void {
  if (registry.readProfile) profileReaders.delete(registry.readProfile);
  registry.readProfile = undefined;
  registry.unsubscribeAuth?.();
  registry.unsubscribeAuth = undefined;
  registry.unsubscribeCache?.();
  registry.unsubscribeCache = undefined;
}

function handleAuthStateEvent(
  queryClient: QueryClient,
  registry: ClientAuthRegistry,
  event: AuthStateChangeEvent,
): void {
  if (
    event.reason !== 'logout' &&
    event.reason !== 'identity-change' &&
    event.reason !== 'clear'
  ) {
    return;
  }

  const hasRealCache = typeof queryClient.getQueryCache === 'function';
  const cache = hasRealCache ? queryClient.getQueryCache() : undefined;

  for (const { queryKey, queryHash, kind } of [...registry.keys.values()]) {
    if (cache) {
      const query = cache.get(queryHash);
      if (!query) {
        continue;
      }

      const isInitiatingQuery =
        event.source?.queryClient === queryClient &&
        event.source.queryHash === queryHash;
      guardHydration(query);
      clearResetSnapshot(query);
      // Keep the incoming profile even if it was just seeded and is waiting
      // for its first observer to subscribe.
      if (
        event.reason === 'identity-change' &&
        isInitiatingQuery &&
        kind === 'profile'
      ) {
        continue;
      }
      if (query.getObserversCount() === 0) {
        void query.cancel({ silent: true, revert: false });
        cache.remove(query);
        continue;
      }

      if (event.reason === 'logout' && isInitiatingQuery) {
        // Manual writes replace TanStack's cancellation snapshot, so retry
        // cancellation cannot restore credentials. Let the request settle.
        query.setData(kind === 'profile' ? null : undefined, {
          manual: true,
        });
        if (kind === 'access-token') query.invalidate();
        continue;
      }

      void query.cancel({ silent: true, revert: false });
      if (kind === 'profile') {
        clearProfileQueryState(query, event.reason !== 'logout');
      } else {
        clearPendingQueryState(query);
      }
      if (event.reason === 'identity-change' && query.isActive()) {
        void queryClient.invalidateQueries({
          predicate: (candidate) => candidate.queryHash === queryHash,
        });
      }
      continue;
    }

    // Fallback for lightweight mocked QueryClients in unit tests that do not
    // implement `getQueryCache()`.
    if (event.reason === 'logout' || event.reason === 'clear') {
      void queryClient.cancelQueries?.({ queryKey, exact: true });
      if (kind === 'profile') {
        queryClient.setQueryData?.(queryKey, null);
      } else {
        queryClient.setQueryData?.(queryKey, undefined);
      }
    } else if (kind === 'profile') {
      void queryClient.cancelQueries?.({ queryKey, exact: true });
      queryClient.setQueryData?.(queryKey, null);
      void queryClient.invalidateQueries?.({ queryKey, exact: true });
    } else {
      void queryClient.cancelQueries?.({ queryKey, exact: true });
      queryClient.setQueryData?.(queryKey, undefined);
      void queryClient.invalidateQueries?.({ queryKey, exact: true });
    }
  }
}

function adoptAfterInvalidation(query: Query): void {
  if (guardedQueries.has(query)) return;
  guardHydration(query);
  void query.cancel({ silent: true, revert: false });
  clearResetSnapshot(query);
  clearPendingQueryState(query);
}

// TanStack v5 restores snapshots with setState (omitting fetchStatus) or
// fetch(undefined, {initialPromise}) for streams. A server fetch can finish after a
// switch with the previous login's cookies. Timestamps cannot identify it,
// and cache notifications arrive *after* observers have seen the data.
// Guard only this auth query instance. Normal fetches, manual setQueryData,
// cancellation and reset still use TanStack's own implementation.
function guardHydration(query: Query): void {
  if (guardedQueries.has(query)) return;
  guardedQueries.add(query);
  const setState = query.setState.bind(query);
  const fetch = query.fetch.bind(query);
  query.setState = (state) => {
    if (
      'data' in state &&
      'dataUpdatedAt' in state &&
      !('fetchStatus' in state)
    )
      return;
    setState(state);
  };
  query.fetch = (options, fetchOptions) => {
    if (fetchOptions?.initialPromise) {
      void fetchOptions.initialPromise.catch(() => {});
      return Promise.resolve(query.state.data);
    }
    return fetch(options, fetchOptions);
  };
}

function clearResetSnapshot(query: Query) {
  const snapshot = query.resetState;
  if (!snapshot) return;
  if (snapshot === query.state) query.setState({});
  snapshot.data = undefined;
  snapshot.dataUpdatedAt = 0;
  snapshot.status = 'pending';
}

function clearProfileQueryState(query: Query, isInvalidated: boolean): void {
  query.setState({
    data: null,
    dataUpdatedAt: Date.now(),
    status: 'success',
    fetchStatus: 'idle',
    error: null,
    errorUpdatedAt: 0,
    isInvalidated,
  });
}

function clearPendingQueryState(query: Query): void {
  query.setState({
    data: undefined,
    dataUpdatedAt: 0,
    status: 'pending',
    fetchStatus: 'idle',
    error: null,
    errorUpdatedAt: 0,
    isInvalidated: true,
  });
}

// Clearing credentials is unconditional. Never pass internal null/undefined
// values to a merge function that expects a successful endpoint response.
export function authStructuralSharing(
  client: QueryClient,
  queryKey: QueryKey,
  sharing: Query['options']['structuralSharing'],
) {
  const merge =
    sharing ?? client.defaultQueryOptions?.({ queryKey }).structuralSharing;
  if (typeof merge !== 'function') return merge;
  return (previous: unknown, incoming: unknown) => {
    if (incoming == null || previous === incoming) return incoming;
    // A custom merge must not carry the outgoing profile into the new
    // login's cancellation snapshot, even for the same sub in a new tenant.
    const before = profileIdentity(previous);
    const after = profileIdentity(incoming);
    if (before && after && identitiesDiffer(before, after)) return incoming;
    return merge(previous, incoming);
  };
}
