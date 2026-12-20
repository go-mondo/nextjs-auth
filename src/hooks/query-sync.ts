import type { QueryClient, QueryKey } from '@tanstack/react-query';
import {
  type AuthStateChangeEvent,
  subscribeAuthStateChange,
} from './auth-sync';

export type AuthQueryKind = 'profile' | 'access-token';

type TrackedAuthQuery = {
  queryKey: QueryKey;
  kind: AuthQueryKind;
};

type ClientAuthRegistry = {
  keys: Map<string, TrackedAuthQuery>;
  unsubscribeAuth?: () => void;
  unsubscribeCache?: () => void;
};

const registries = new WeakMap<QueryClient, ClientAuthRegistry>();

/**
 * Registers an auth query key (`useUserProfile` or `useAccessToken`) with a
 * single per-`QueryClient` coordinator.
 *
 * Because subscription lifetime tracks the cached queries rather than
 * individual React component mounts:
 * - Multiple mounted hooks sharing a query key reset/invalidate it only once
 *   per auth event.
 * - Cached queries whose components have unmounted are still removed on logout
 *   or account switch so remounts (even with `staleTime: Infinity`) cannot
 *   reuse a previous account's credentials.
 * - Mounted disabled (`enabled: false`) observers stay attached and drop stale
 *   data immediately without being prematurely detached from the cache.
 * - `logout` cancels and clears without refetching (preventing repopulation
 *   while a logout POST is pending and preventing `ERR_INVALID_REFRESH_TOKEN`
 *   refetch loops), whereas `identity-change` refetches active observers once.
 */
export function registerAuthQuery(
  queryClient: QueryClient,
  queryKey: QueryKey,
  kind: AuthQueryKind,
): () => void {
  let registry = registries.get(queryClient);
  if (!registry) {
    registry = { keys: new Map() };
    registries.set(queryClient, registry);
  }

  const serializedKey = serializeQueryKey(queryKey);
  registry.keys.set(serializedKey, { queryKey, kind });

  ensureSubscribed(queryClient, registry);

  // Real QueryClients detach automatically via QueryCache 'removed' events so
  // cached queries stay tracked even while components are unmounted. For
  // lightweight mocked QueryClients without getQueryCache(), detach on effect
  // cleanup so test mocks do not retain stale listeners across cases.
  const hasRealCache = typeof queryClient.getQueryCache === 'function';
  if (hasRealCache) {
    return () => {};
  }

  const activeRegistry = registry;
  return () => {
    activeRegistry.keys.delete(serializedKey);
    if (activeRegistry.keys.size === 0) {
      detachRegistry(activeRegistry);
    }
  };
}

/**
 * Serializes a query key deterministically for deduplication.
 */
export function serializeQueryKey(queryKey: QueryKey): string {
  try {
    return JSON.stringify(queryKey);
  } catch {
    return String(queryKey);
  }
}

function ensureSubscribed(
  queryClient: QueryClient,
  registry: ClientAuthRegistry,
): void {
  if (!registry.unsubscribeAuth) {
    registry.unsubscribeAuth = subscribeAuthStateChange((event) => {
      handleAuthStateEvent(queryClient, registry, event);
    });
  }

  if (
    !registry.unsubscribeCache &&
    typeof queryClient.getQueryCache === 'function'
  ) {
    const cache = queryClient.getQueryCache();
    if (cache && typeof cache.subscribe === 'function') {
      registry.unsubscribeCache = cache.subscribe((cacheEvent) => {
        if (cacheEvent.type !== 'removed') {
          return;
        }
        const removedKey = serializeQueryKey(cacheEvent.query.queryKey);
        registry.keys.delete(removedKey);
        if (registry.keys.size === 0) {
          detachRegistry(registry);
        }
      });
    }
  }
}

function detachRegistry(registry: ClientAuthRegistry): void {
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
  if (event.reason !== 'logout' && event.reason !== 'identity-change') {
    return;
  }

  const hasRealCache = typeof queryClient.getQueryCache === 'function';
  const cache = hasRealCache ? queryClient.getQueryCache() : undefined;

  for (const { queryKey, kind } of [...registry.keys.values()]) {
    if (cache) {
      const query = cache.find({ queryKey, exact: true });
      if (!query) {
        continue;
      }

      const observersCount = query.getObserversCount();

      // Truly unmounted cached query (zero observers): remove completely so a
      // later remount (even with `staleTime: Infinity`) cannot read stale data.
      if (observersCount === 0) {
        void queryClient.cancelQueries({ queryKey, exact: true });
        queryClient.removeQueries({ queryKey, exact: true });
        continue;
      }

      if (event.reason === 'logout') {
        // Cancel and clear immediately WITHOUT refetching so an in-flight
        // logout POST cannot repopulate the outgoing account and a revoked
        // refresh token cannot trigger a refetch loop.
        void queryClient.cancelQueries({ queryKey, exact: true });
        if (kind === 'profile') {
          queryClient.setQueryData(queryKey, null);
        } else {
          clearTokenQueryState(query);
        }
        continue;
      }

      // `identity-change` for a mounted query (observersCount > 0):
      if (kind === 'profile') {
        void queryClient.cancelQueries({ queryKey, exact: true });
        queryClient.setQueryData(queryKey, null);
        if (query.isActive()) {
          void queryClient.invalidateQueries({ queryKey, exact: true });
        }
      } else if (query.isActive()) {
        // Active (enabled) token observer: reset ONCE per (QueryClient, key)
        // to drop the old token and trigger a single refetch for the new user.
        void queryClient.resetQueries({ queryKey, exact: true });
      } else {
        // Disabled (enabled: false) mounted token observer: keep attached and
        // clear cached data without forcing a refetch.
        void queryClient.cancelQueries({ queryKey, exact: true });
        clearTokenQueryState(query);
      }
      continue;
    }

    // Fallback for lightweight mocked QueryClients in unit tests that do not
    // implement `getQueryCache()`.
    if (event.reason === 'logout') {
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
      void queryClient.resetQueries?.({ queryKey, exact: true });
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
