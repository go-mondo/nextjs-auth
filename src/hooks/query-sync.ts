import {
  type NotifyOnChangeProps,
  type Query,
  type QueryClient,
  type QueryKey,
  type QueryKeyHashFunction,
  type UseQueryResult,
  useQueryErrorResetBoundary,
} from '@tanstack/react-query';
import { useCallback, useEffect, useRef, useSyncExternalStore } from 'react';
import {
  type AuthStateChangeEvent,
  getInvalidationGeneration,
  identitiesDiffer,
  isCurrentInvalidationGeneration,
  type ProfileIdentity,
  profileIdentity,
  rememberCachedIdentity,
  subscribeAuthCache,
  subscribeAuthGeneration,
} from './auth-sync';

// A caller's timeout and TanStack's cancellation both bound the same request.
// The fetch helpers also check the signal after each asynchronous body read.
export function authQueryRequest(request?: RequestInit, signal?: AbortSignal) {
  if (!signal) return request;
  return {
    ...request,
    signal: request?.signal ? anySignal(signal, request.signal) : signal,
  };
}

// `AbortSignal.any` is missing from browsers that predate 2024.
function anySignal(a: AbortSignal, b: AbortSignal): AbortSignal {
  if (typeof AbortSignal.any === 'function') return AbortSignal.any([a, b]);
  const controller = new AbortController();
  const aborted = a.aborted ? a : b.aborted ? b : undefined;
  if (aborted) {
    controller.abort(aborted.reason);
    return controller.signal;
  }
  const onAbort = (event: Event) => {
    a.removeEventListener('abort', onAbort);
    b.removeEventListener('abort', onAbort);
    controller.abort((event.target as AbortSignal).reason);
  };
  a.addEventListener('abort', onAbort, { once: true });
  b.addEventListener('abort', onAbort, { once: true });
  return controller.signal;
}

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

type AuthQueryWrites = {
  setState: Query['setState'];
  guardedGeneration?: number;
  applyProfile?: (data: unknown, write: () => unknown) => unknown;
};

const registries = new WeakMap<QueryClient, ClientAuthRegistry>();
const queryWrites = new WeakMap<Query, AuthQueryWrites>();
const profileReaders = new Set<
  NonNullable<ClientAuthRegistry['readProfile']>
>();

type SeedOptions = {
  initialData?: unknown;
  initialDataUpdatedAt?: number | (() => number | undefined);
  gcTime?: number;
};

type AuthQueryOptions<Key extends QueryKey> = SeedOptions & {
  queryKeyHashFn?: QueryKeyHashFunction<Key>;
  queryHash?: string;
  structuralSharing?: Query['options']['structuralSharing'];
};

// Both hooks use the same identity, bootstrap rules and generation subscription.
export function useAuthQuerySync<Key extends QueryKey>(
  client: QueryClient,
  queryKey: Key,
  kind: AuthQueryKind,
  options: AuthQueryOptions<Key>,
) {
  const queryHash = resolveQueryHash(client, queryKey, options);
  const generation = useSyncExternalStore(
    subscribeAuthGeneration,
    getInvalidationGeneration,
    () => 0,
  );
  seedAuthQuery(client, queryKey, kind, queryHash, options, generation);
  // biome-ignore lint/correctness/useExhaustiveDependencies: queryHash tracks the canonical identity of queryKey.
  useEffect(
    () => registerAuthQuery(client, queryKey, kind, queryHash, generation),
    [client, queryHash, kind],
  );
  // An earlier subscriber can interrupt the observer's cache update. Until
  // React commits this generation its previous projection may still belong
  // to the outgoing session, even when rendering with fresh options.
  const committed = useRef(generation);
  useEffect(() => {
    committed.current = generation;
  }, [generation]);
  const merge =
    options.structuralSharing ??
    client.defaultQueryOptions?.({ queryKey }).structuralSharing;
  return {
    queryHash,
    structuralSharing:
      typeof merge === 'function'
        ? authStructuralSharing(merge, generation, committed)
        : merge,
  };
}

/**
 * Seed a new auth query as current data only. TanStack snapshots initialData
 * for resetQueries(), including defaults registered on the client. Both the
 * cache entry and the observer must therefore start with initialData disabled.
 */
function seedAuthQuery(
  client: QueryClient,
  queryKey: QueryKey,
  kind: AuthQueryKind,
  queryHash: string,
  options: SeedOptions,
  generation: number,
): void {
  const cache = client.getQueryCache?.();
  if (!cache) return;
  // A QueryClient can have been hydrated before its first auth hook, even
  // before a logout reported by a standalone request. Only the page's initial
  // generation (and SSR, where getServerSnapshot returns 0) can safely
  // bootstrap from unversioned data.
  const existing = cache.get(queryHash);
  if (generation > 0) {
    const writes = existing ? queryWrites.get(existing) : undefined;
    if (
      existing &&
      writes?.guardedGeneration !== undefined &&
      writes.guardedGeneration >= generation
    ) {
      return;
    }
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
    adoptAfterInvalidation(query, generation);
    trackOnExistingRegistry(client, queryKey, kind, queryHash);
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
    trackOnExistingRegistry(client, queryKey, kind, queryHash);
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
  // Only record into an already-subscribed client registry (never subscribe,
  // open BroadcastChannel, or mutate auth-sync singletons during render/SSR).
  trackOnExistingRegistry(client, queryKey, kind, queryHash);
}

function trackOnExistingRegistry(
  queryClient: QueryClient,
  queryKey: QueryKey,
  kind: AuthQueryKind,
  queryHash: string,
): void {
  const registry = registries.get(queryClient);
  if (!registry || registry.keys.has(queryHash)) return;
  registry.keys.set(queryHash, {
    queryKey,
    queryHash,
    kind,
    mounts: 0,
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
function resolveQueryHash<TQueryKey extends QueryKey = QueryKey>(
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
function registerAuthQuery(
  queryClient: QueryClient,
  queryKey: QueryKey,
  kind: AuthQueryKind,
  queryHash: string,
  renderGeneration: number,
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
  // If an auth invalidation occurred between render and effect commit before
  // the query was tracked, reconcile and clear any stale data immediately.
  const currentGeneration = getInvalidationGeneration();
  if (query && currentGeneration !== renderGeneration) {
    adoptAfterInvalidation(query, currentGeneration);
  }
  if (kind === 'profile' && query) trackProfileWrites(queryClient, query);

  const activeRegistry = registry;
  return () => {
    tracked.mounts -= 1;
    if (!queryClient.getQueryCache?.()?.get(queryHash)) {
      forgetUnmountedQuery(activeRegistry, queryHash);
    }
  };
}

// A cache subscription runs after observers have seen a write. Intercept
// both TanStack entry points on registered profile queries so hydration,
// streamed values and setQueryData use the same ordering as network results.
function trackProfileWrites(queryClient: QueryClient, query: Query): void {
  const writes = interceptQueryWrites(query);
  if (writes.applyProfile) return;
  const source = { queryClient, queryHash: query.queryHash };
  const setData = query.setData.bind(query);
  const apply = (data: unknown, write: () => unknown) => {
    const identity = profileIdentity(data);
    if (!identity) return write();
    let result: unknown;
    const switched = rememberCachedIdentity(identity, source, () => {
      result = commitProfileChange(query, write);
    });
    return switched ? result : write();
  };
  writes.applyProfile = apply;
  query.setData = (data, options) => apply(data, () => setData(data, options));
  // A preloaded query can already contain the incoming profile on mount.
  const identity = profileIdentity(query.state.data);
  if (identity) rememberCachedIdentity(identity, source);
}

// A cache replacement supersedes any background fetch. Cancellation can
// synchronously trigger a newer auth event, which takes precedence.
function commitProfileChange(query: Query, write: () => unknown): unknown {
  const generation = getInvalidationGeneration();
  if (query.state.fetchStatus !== 'idle') {
    void query.cancel({ silent: true, revert: false });
    query.setState({ fetchStatus: 'idle' });
  }
  if (isCurrentInvalidationGeneration(generation)) return write();
}

// Hydration can populate SDK keys before their components ever mount.
function trackPreload(registry: ClientAuthRegistry, query: Query) {
  const { queryHash, queryKey } = query;
  if (registry.keys.has(queryHash) || queryKey[0] !== 'mondo-auth') return;
  const name = queryKey[1];
  if (name !== 'access-token' && name !== 'user-profile') return;
  const kind = name === 'user-profile' ? 'profile' : 'access-token';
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
    const clientRef = new WeakRef(queryClient);
    const registryRef = new WeakRef(registry);
    let unsubscribeAuth: (() => void) | undefined;
    unsubscribeAuth = subscribeAuthCache((event) => {
      const liveClient = clientRef.deref();
      const liveRegistry = registryRef.deref();
      if (!liveClient || !liveRegistry) {
        unsubscribeAuth?.();
        return;
      }
      handleAuthStateEvent(liveClient, liveRegistry, event);
    });
    registry.unsubscribeAuth = unsubscribeAuth;
  }

  if (
    !registry.unsubscribeCache &&
    typeof queryClient.getQueryCache === 'function'
  ) {
    const cache = queryClient.getQueryCache();
    if (cache && typeof cache.subscribe === 'function') {
      const observeAdded = (query: Query) => {
        if (isCurrentInvalidationGeneration(0)) {
          trackPreload(registry, query);
        } else if (registry.keys.get(query.queryHash)?.mounts) {
          // A mounted observer can reattach after clear()/removeQueries().
          // Hydration may have recreated the key before its next refetch.
          adoptAfterInvalidation(query, getInvalidationGeneration());
        }
        if (registry.keys.get(query.queryHash)?.kind === 'profile') {
          trackProfileWrites(queryClient, query);
        }
      };
      for (const query of cache.getAll()) observeAdded(query);
      const cacheRef = new WeakRef(cache);
      const registryRef = new WeakRef(registry);
      const readProfile: NonNullable<ClientAuthRegistry['readProfile']> = (
        identity,
      ) => {
        const liveCache = cacheRef.deref();
        const liveRegistry = registryRef.deref();
        if (!liveCache || !liveRegistry) {
          profileReaders.delete(readProfile);
          return undefined;
        }
        for (const tracked of liveRegistry.keys.values()) {
          if (tracked.kind !== 'profile') continue;
          const cached = profileIdentity(
            liveCache.get(tracked.queryHash)?.state.data,
          );
          if (cached && identitiesDiffer(cached, identity)) return cached;
        }
        return undefined;
      };
      registry.readProfile = readProfile;
      profileReaders.add(readProfile);
      registry.unsubscribeCache = cache.subscribe((cacheEvent) => {
        if (cacheEvent.type === 'added') {
          observeAdded(cacheEvent.query);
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

  const generation = getInvalidationGeneration();
  for (const tracked of [...registry.keys.values()]) {
    if (!isCurrentInvalidationGeneration(generation)) return;
    try {
      invalidateAuthQuery(queryClient, tracked, event);
    } catch {
      // A subscriber may throw synchronously. Always clear the other keys.
    }
  }
}

function invalidateAuthQuery(
  queryClient: QueryClient,
  { queryKey, queryHash, kind }: TrackedAuthQuery,
  event: AuthStateChangeEvent,
) {
  const cache = queryClient.getQueryCache?.();
  if (cache) {
    const query = cache.get(queryHash);
    if (!query) {
      return;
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
      return;
    }
    if (query.getObserversCount() === 0) {
      void query.cancel({ silent: true, revert: false });
      cache.remove(query);
      return;
    }

    if (event.reason === 'logout' && isInitiatingQuery) {
      // Let the initiating request settle with its own error. Never
      // publish a successful token result with empty data.
      if (kind === 'access-token') clearPendingQueryState(query, true);
      else query.setData(null, { manual: true });
      return;
    }

    const generation = getInvalidationGeneration();
    void query.cancel({ silent: true, revert: false });
    try {
      if (kind === 'profile') {
        clearProfileQueryState(query, event.reason !== 'logout');
      } else {
        clearPendingQueryState(query);
      }
    } finally {
      // A subscriber can throw or supersede this event during the clear.
      if (
        event.reason === 'identity-change' &&
        isCurrentInvalidationGeneration(generation) &&
        query.isActive()
      ) {
        void queryClient.invalidateQueries({
          predicate: (candidate) => candidate.queryHash === queryHash,
        });
      }
    }
    return;
  }

  void queryClient.cancelQueries?.({ queryKey, exact: true });
  queryClient.setQueryData?.(queryKey, kind === 'profile' ? null : undefined);
  if (event.reason === 'identity-change') {
    void queryClient.invalidateQueries?.({ queryKey, exact: true });
  }
}

function adoptAfterInvalidation(
  query: Query,
  generation = getInvalidationGeneration(),
): void {
  const existing = queryWrites.get(query);
  if (
    existing?.guardedGeneration !== undefined &&
    existing.guardedGeneration >= generation
  ) {
    return;
  }
  guardHydration(query, generation);
  void query.cancel({ silent: true, revert: false });
  clearResetSnapshot(query);
  clearPendingQueryState(query);
}

// A resolved Flight stream can arrive with fetchStatus: 'idle'. Treat
// restored data as a snapshot regardless of that field. Fetches and manual
// writes use setData, while a cancellation can only reinstate current data.
function isSnapshot(state: Partial<Query['state']>): boolean {
  return (
    'data' in state && 'dataUpdatedAt' in state && state.data !== undefined
  );
}

// A query may be registered as a profile before or after its first
// invalidation. Use one entry point so a rejected snapshot can never change
// identity, publish an event, or cancel a fresh request.
function interceptQueryWrites(query: Query): AuthQueryWrites {
  const existing = queryWrites.get(query);
  if (existing) return existing;
  const setState = query.setState.bind(query);
  const writes: AuthQueryWrites = { setState };
  queryWrites.set(query, writes);
  query.setState = (state) => {
    if (
      writes.guardedGeneration !== undefined &&
      'dataUpdatedAt' in state &&
      'data' in state
    ) {
      if (!('fetchStatus' in state)) return;
      if (isSnapshot(state) && state.data !== query.state.data) {
        // Settle a cancellation without restoring its outgoing credentials.
        if (query.state.fetchStatus !== 'idle')
          setState({ fetchStatus: 'idle' });
        return;
      }
    }
    if (
      writes.applyProfile &&
      isSnapshot(state) &&
      state.data !== query.state.data
    ) {
      writes.applyProfile(state.data, () => setState(state));
    } else setState(state);
  };
  return writes;
}

function guardHydration(
  query: Query,
  generation = getInvalidationGeneration(),
): void {
  const writes = interceptQueryWrites(query);
  const alreadyWrapped = writes.guardedGeneration !== undefined;
  writes.guardedGeneration = Math.max(
    writes.guardedGeneration ?? -1,
    generation,
  );
  if (alreadyWrapped) return;
  const fetch = query.fetch.bind(query);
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
  // Only the SDK can publish a signed-out snapshot after invalidation.
  const clear = queryWrites.get(query)?.setState ?? query.setState.bind(query);
  clear({
    data: null,
    dataUpdatedAt: Date.now(),
    status: 'success',
    fetchStatus: 'idle',
    error: null,
    errorUpdatedAt: 0,
    isInvalidated,
  });
}

function clearPendingQueryState(query: Query, keepFetch = false): void {
  query.setState({
    data: undefined,
    dataUpdatedAt: 0,
    status: 'pending',
    fetchStatus: keepFetch ? query.state.fetchStatus : 'idle',
    error: null,
    errorUpdatedAt: 0,
    isInvalidated: true,
  });
}

// Clearing credentials is unconditional. Never pass internal null/undefined
// values to a merge function that expects a successful endpoint response.
function authStructuralSharing(
  merge: (previous: unknown, incoming: unknown) => unknown,
  generation: number,
  committed: { readonly current: number },
) {
  return (previous: unknown, incoming: unknown) => {
    if (
      committed.current !== generation ||
      !isCurrentInvalidationGeneration(generation) ||
      previous == null ||
      incoming == null ||
      previous === incoming ||
      incoming instanceof SelectionFailure ||
      previous instanceof SelectionFailure
    )
      return incoming;
    // A custom merge must not carry the outgoing profile into the new
    // login's cancellation snapshot, even for the same sub in a new tenant.
    const before = profileIdentity(previous);
    const after = profileIdentity(incoming);
    if (before && after && identitiesDiffer(before, after)) return incoming;
    return merge(previous, incoming);
  };
}

// TanStack retains the last successful selection when a selector throws.
// Return a failure to this observer instead, so the previous projection is
// discarded without publishing any synthetic values to the shared Query.
class SelectionFailure {
  readonly timestamp = Date.now();
  constructor(readonly error: Error) {}
}

export function useAuthSelectionOptions<Input, Output>(
  select: ((data: Input) => Output) | undefined,
  notify: NotifyOnChangeProps,
) {
  const wrapped = useCallback(
    (data: Input) => {
      try {
        return select?.(data);
      } catch (error) {
        return new SelectionFailure(
          error instanceof Error ? error : new Error(String(error)),
        );
      }
    },
    [select],
  );
  if (!select) return {};
  return {
    select: wrapped,
    // Selection failures and recovery change the observer's data even if the
    // underlying request stays successful. Include them in explicit filters.
    notifyOnChangeProps:
      notify &&
      (() => {
        const props = typeof notify === 'function' ? notify() : notify;
        return Array.isArray(props) && !props.includes('data')
          ? [...props, 'data' as const]
          : props;
      }),
  };
}

export function useAuthResult<T, Raw, Key extends QueryKey>(
  result: UseQueryResult<T, Error>,
  selected: boolean,
  client: QueryClient,
  hash: string,
  throwOnError?:
    | boolean
    | ((error: Error, query: Query<Raw, Error, Raw, Key>) => boolean),
): UseQueryResult<T, Error> {
  const boundary = useQueryErrorResetBoundary();
  const original = result.refetch;
  const refetch = useCallback<typeof original>(
    async function refetch(options): Promise<UseQueryResult<T, Error>> {
      const next = normalizeSelection(await original(options), refetch);
      if (options?.throwOnError && next.isError) throw next.error;
      return next;
    },
    [original],
  );
  if (!selected) return result;

  const next = normalizeSelection(result, refetch);
  if (
    result.data instanceof SelectionFailure &&
    !result.isFetching &&
    !boundary.isReset()
  ) {
    // The observer saw a successful fetch. Apply the hook's error boundary
    // policy to a failed projection just as TanStack does for a fetch error.
    const query = client.getQueryCache().get<Raw, Error, Raw, Key>(hash);
    if (query) {
      const policy =
        throwOnError ??
        client.defaultQueryOptions<Raw, Error, T, Raw, Key>({
          queryKey: query.queryKey,
        }).throwOnError;
      const { error } = result.data;
      if (typeof policy === 'function' ? policy(error, query) : policy)
        throw error;
    }
  }
  return next;
}

function normalizeSelection<T>(
  result: UseQueryResult<T, Error>,
  refetch: UseQueryResult<T, Error>['refetch'],
): UseQueryResult<T, Error> {
  const failure =
    result.data instanceof SelectionFailure ? result.data : undefined;
  if (!failure) {
    // Preserve TanStack's lazy property tracking.
    return new Proxy(result, {
      get(target, prop) {
        return prop === 'refetch' ? refetch : Reflect.get(target, prop);
      },
    });
  }
  return {
    ...result,
    data: undefined,
    error: failure.error,
    errorUpdatedAt: failure.timestamp,
    status: 'error',
    isError: true,
    isSuccess: false,
    isLoadingError: true,
    isRefetchError: false,
    isPending: false,
    isLoading: false,
    isInitialLoading: false,
    isPlaceholderData: false,
    refetch,
  };
}
