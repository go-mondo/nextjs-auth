import type {
  QueryClient,
  QueryKey,
  QueryKeyHashFunction,
} from '@tanstack/react-query';
import {
  type AuthStateChangeEvent,
  getAuthGeneration,
  isLogoutPending,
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
  readProfile?: (subject: string) => string | undefined;
};

const registries = new WeakMap<QueryClient, ClientAuthRegistry>();
// Query defaults and hook props can outlive every cache entry and observer.
// Treat them as bootstrap data for the client's original auth generation.
const seedGenerations = new WeakMap<QueryClient, number>();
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
  const generation = getAuthGeneration();
  if (!seedGenerations.has(client)) seedGenerations.set(client, generation);

  const existing = cache.get(queryHash);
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
  if (seedGenerations.get(client) !== generation || isLogoutPending()) return;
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
export function differentCachedSubject(subject: string): string | undefined {
  for (const read of profileReaders) {
    const cached = read(subject);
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
  ensureSubscribed(queryClient, registry);

  const activeRegistry = registry;
  return () => {
    tracked.mounts -= 1;
    if (!queryClient.getQueryCache?.()?.get(queryHash)) {
      forgetUnmountedQuery(activeRegistry, queryHash);
    }
  };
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
      registry.readProfile = (subject) => {
        for (const tracked of registry.keys.values()) {
          if (tracked.kind !== 'profile') continue;
          const data = cache.get(tracked.queryHash)?.state.data;
          if (
            isPlainObject(data) &&
            typeof data.sub === 'string' &&
            data.sub &&
            data.sub !== subject
          ) {
            return data.sub;
          }
        }
        return undefined;
      };
      profileReaders.add(registry.readProfile);
      registry.unsubscribeCache = cache.subscribe((cacheEvent) => {
        if (cacheEvent.type !== 'removed') {
          return;
        }
        const { query } = cacheEvent;
        const tracked = registry.keys.get(query.queryHash);
        // Removal detaches the query from the cache, but mounted observers
        // continue to read its state until a render or refetch replaces it.
        if (tracked && query.getObserversCount() > 0) {
          if (tracked.kind === 'profile') query.setData(null);
          else clearTokenQueryState(query);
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

      const observersCount = query.getObserversCount();

      // Truly unmounted cached query (zero observers): remove completely so a
      // later remount (even with `staleTime: Infinity`) cannot read stale data.
      if (observersCount === 0) {
        void query.cancel({ silent: true, revert: false });
        cache.remove(query);
        continue;
      }

      // A preload that was already observed or fetching couldn't be rebuilt
      // at mount. TanStack v5 exposes its reset snapshot separately from the
      // live state. Detach the live state first if they still share an object.
      const snapshot = query.resetState;
      if (snapshot?.data !== undefined) {
        if (snapshot === query.state) query.setState({});
        snapshot.data = undefined;
        snapshot.dataUpdatedAt = 0;
        snapshot.status = 'pending';
      }

      const isInitiatingQuery =
        event.source?.queryClient === queryClient &&
        event.source.queryHash === queryHash;

      if (event.reason === 'clear') {
        // Explicit cache clear: cancel pending work and drop cached data
        // consistently with AccessTokenProvider without initiating logout.
        void query.cancel({ silent: true, revert: false });
        if (kind === 'profile') {
          query.setData(null);
          query.setState({ isInvalidated: true });
        } else {
          clearTokenQueryState(query);
        }
        continue;
      }

      if (event.reason === 'logout') {
        if (isInitiatingQuery) {
          if (kind === 'access-token') {
            // Preserve the initiating fetch so TanStack Query settles with the
            // thrown FetchAccessTokenError, while immediately clearing any
            // prior cached token value.
            query.setState({
              data: undefined,
              dataUpdatedAt: 0,
              isInvalidated: true,
            });
          } else {
            // Preserve the initiating profile fetch so its 401/null result
            // settles cleanly at status: 'success', data: undefined instead of
            // surfacing a CancelledError.
            query.setData(null);
          }
          continue;
        }

        // Silently cancel and clear immediately WITHOUT refetching so an
        // in-flight logout POST cannot repopulate the outgoing account, a
        // revoked refresh token cannot trigger a refetch loop, and cancelled
        // work never surfaces CancelledError on the observer.
        void query.cancel({ silent: true, revert: false });
        if (kind === 'profile') {
          query.setData(null);
        } else {
          clearTokenQueryState(query);
        }
        continue;
      }

      // `identity-change` for a mounted query (observersCount > 0):
      if (isInitiatingQuery && kind === 'profile') {
        // This profile query just fetched the new user's profile and triggered
        // the identity-change notification; let its fetch settle naturally.
        continue;
      }

      void query.cancel({ silent: true, revert: false });
      if (kind === 'profile') {
        query.setData(null);
        if (query.isActive()) {
          void queryClient.invalidateQueries({
            predicate: (candidate) => candidate.queryHash === queryHash,
          });
        }
      } else {
        // Explicitly clear token state instead of calling `resetQueries`, which
        // would restore `initialData` from the previous account while the
        // refetch is pending or if it fails.
        clearTokenQueryState(query);
        if (query.isActive()) {
          void queryClient.invalidateQueries({
            predicate: (candidate) => candidate.queryHash === queryHash,
          });
        }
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

function clearTokenQueryState(query: {
  setState: (state: Record<string, unknown>) => void;
}): void {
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
