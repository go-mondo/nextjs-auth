import {
  type QueryKey,
  type UseQueryOptions,
  type UseQueryResult,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';
import { useCallback } from 'react';
import { getPublicSessionRoute } from '../config/routes';
import type { Claims, UserProfile } from '../session/types';
import {
  type AuthStateChangeSource,
  clearLogoutPending,
  getAuthGeneration,
  getExpiredPendingLogoutSince,
  isCurrentAuthGeneration,
  isLogoutPendingForSubject,
  type ProfileIdentity,
  profileIdentity,
  rememberCachedIdentity,
  reportMissingSession,
  subscribeAuthStateChange,
  trackUserIdentity,
} from './auth-sync';
import {
  authQueryRequest,
  differentCachedIdentity,
  useAuthQuerySync,
  useAuthResult,
  useAuthSelectionOptions,
} from './query-sync';

/**
 * JSON shapes accepted from the mounted session route.
 *
 * The default session route returns `{ user }` as part of the safe public
 * session, and apps may also transform that route to return the user profile
 * directly.
 */
export type UserProfileEndpointResponse<UserClaims extends Claims = Claims> =
  | { user?: UserProfile<UserClaims> | null | undefined }
  | UserProfile<UserClaims>
  | null
  | undefined;

/**
 * Options for fetching the current user profile from browser code.
 */
export type FetchUserProfileOptions = {
  /**
   * Mounted session route. Defaults to `/auth/session`.
   */
  route?: string;

  /**
   * Additional fetch options merged with `credentials: "same-origin"`.
   */
  request?: RequestInit;
};

/**
 * Default TanStack Query key used by {@link useUserProfile}.
 */
export type UseUserProfileQueryKey = readonly [
  'mondo-auth',
  'user-profile',
  string,
];

/**
 * Options accepted by {@link useUserProfile}.
 *
 * The hook owns `queryFn` and ignores `placeholderData` so a pending query
 * cannot display a previous account. Pass `queryKey` to override the default.
 */
export type UseUserProfileOptions<
  UserClaims extends Claims = Claims,
  TData = UserProfile<UserClaims> | undefined,
  TQueryKey extends QueryKey = UseUserProfileQueryKey,
> = FetchUserProfileOptions &
  Omit<
    UseQueryOptions<
      UserProfile<UserClaims> | undefined,
      Error,
      TData,
      TQueryKey
    >,
    'queryFn' | 'queryKey'
  > & {
    /**
     * TanStack Query key. Defaults to `["mondo-auth", "user-profile", route]`.
     */
    queryKey?: TQueryKey;
  };

/**
 * Fetches the currently authenticated user profile from the mounted session
 * route.
 *
 * This reads the app's local server-managed session. It does not call the
 * authorization server directly. When the observed user signs out or changes
 * identity, cross-tab auth caches are notified automatically.
 *
 * @returns The current user profile, or `undefined` when no session exists.
 */
export async function fetchUserProfile<UserClaims extends Claims = Claims>(
  options: FetchUserProfileOptions = {},
): Promise<UserProfile<UserClaims> | undefined> {
  return fetchUserProfileInternal<UserClaims>(options);
}

async function fetchUserProfileInternal<UserClaims extends Claims = Claims>(
  options: FetchUserProfileOptions,
  source?: AuthStateChangeSource,
  previous?: ProfileIdentity,
  commitProfile?: (profile: UserProfile<UserClaims>) => void,
): Promise<UserProfile<UserClaims> | undefined> {
  const { request, route = getPublicSessionRoute() } = options;
  const unsubscribe = subscribeAuthStateChange(() => {});
  try {
    const startGeneration = getAuthGeneration();
    const response = await fetch(route, {
      credentials: 'same-origin',
      ...request,
    });

    request?.signal?.throwIfAborted();
    const expiredPendingAfterHeaders = !isCurrentAuthGeneration(startGeneration)
      ? getExpiredPendingLogoutSince(startGeneration)
      : undefined;
    if (
      !isCurrentAuthGeneration(startGeneration) &&
      !expiredPendingAfterHeaders
    ) {
      return undefined;
    }

    if (response.status === 401) {
      reportMissingSession(source);
      return undefined;
    }

    if (response.status === 403) {
      // A 403 may come from a custom session projection refusal rather than a
      // missing session; return undefined without terminating cached tokens.
      if (previous) rememberCachedIdentity(previous);
      return undefined;
    }

    if (!response.ok) {
      throw new Error(`Unable to load the current user (${response.status}).`);
    }

    const profile = userProfileFromResponse<UserClaims>(
      (await response.json()) as UserProfileEndpointResponse<UserClaims>,
    );
    request?.signal?.throwIfAborted();
    const expiredPending = !isCurrentAuthGeneration(startGeneration)
      ? getExpiredPendingLogoutSince(startGeneration)
      : undefined;
    if (!isCurrentAuthGeneration(startGeneration) && !expiredPending) {
      return undefined;
    }

    const identity = profileIdentity(profile);

    if (expiredPending) {
      if (!profile) {
        // Explicit signed-out JSON (`200 { user: null }`) confirms no session
        // is active, matching how 401 calls reportMissingSession().
        reportMissingSession(source);
        return undefined;
      }
      // A delayed response started during a pending logout must still discard
      // the outgoing user's profile after the timeout, while allowing a
      // genuinely new incoming user's 200 response through instead of caching null.
      if (
        expiredPending.subject === null ||
        !identity ||
        identity.subject === expiredPending.subject
      ) {
        return undefined;
      }
    }

    if (profile && isLogoutPendingForSubject(identity?.subject ?? null)) {
      // Suppress outgoing-account profile results while a logout POST is still
      // pending so focus or background refetches cannot restore the old user.
      return undefined;
    }

    if (!isCurrentAuthGeneration(startGeneration) && !expiredPending) {
      return undefined;
    }

    if (profile) {
      clearLogoutPending();
      if (identity) {
        const generation = trackUserIdentity(
          identity,
          source,
          differentCachedIdentity(identity) ?? previous,
          () => commitProfile?.(profile),
        );
        // Only the profile's own transition can authorize its return. A
        // synchronous listener may have already logged out or switched again.
        if (!isCurrentAuthGeneration(generation)) return undefined;
      }
    } else {
      // Explicit signed-out JSON responses (e.g. `{ user: null }`) confirm no
      // session is active and clear cached tokens even before a profile loads.
      reportMissingSession(source);
    }

    return profile;
  } finally {
    unsubscribe();
  }
}

/**
 * TanStack Query hook for the currently authenticated user profile.
 *
 * Apps must provide a `QueryClientProvider` above this hook. The hook reads the
 * app's local session endpoint, stores `null` as the TanStack Query cache value
 * when signed out (mapping back to `undefined` at the hook boundary so Query v5
 * accepts 401 refetches and clears cached profiles cleanly), and coordinates
 * invalidation per `(QueryClient, queryKey)` across mounted and unmounted
 * queries.
 */
export function useUserProfile<
  UserClaims extends Claims = Claims,
  TData = UserProfile<UserClaims> | undefined,
  TQueryKey extends QueryKey = UseUserProfileQueryKey,
>(
  options: UseUserProfileOptions<UserClaims, TData, TQueryKey> = {},
): UseQueryResult<TData, Error> {
  const {
    queryKey,
    route = getPublicSessionRoute(),
    request,
    select: userSelect,
    ...queryOptions
  } = options;

  const resolvedQueryKey = (queryKey ??
    ([
      'mondo-auth',
      'user-profile',
      route,
    ] satisfies UseUserProfileQueryKey)) as TQueryKey;

  const queryClient = useQueryClient();
  const { queryHash, structuralSharing } = useAuthQuerySync(
    queryClient,
    resolvedQueryKey,
    'profile',
    queryOptions,
  );
  const defaults = queryClient.defaultQueryOptions?.({
    queryKey: resolvedQueryKey,
  });
  const select =
    userSelect ??
    (defaults?.select as UseUserProfileOptions<
      UserClaims,
      TData,
      TQueryKey
    >['select']);
  const selectProfile = useCallback(
    (profile: UserProfile<UserClaims> | null) =>
      select ? select(profile ?? undefined) : (profile ?? undefined),
    [select],
  );
  const selection = useAuthSelectionOptions(
    selectProfile,
    queryOptions.notifyOnChangeProps ?? defaults?.notifyOnChangeProps,
  );
  const result = useQuery({
    queryKey: resolvedQueryKey,
    queryFn: async (context?: { signal?: AbortSignal }) => {
      const mergedRequest = authQueryRequest(request, context?.signal);
      // Hydration and initialData can supply the outgoing profile without a
      // previous network fetch. Read the raw data before any user select().
      const query = queryClient.getQueryCache?.()?.get(queryHash);
      const profile = await fetchUserProfileInternal<UserClaims>(
        {
          request: mergedRequest,
          route,
        },
        { queryClient, queryHash },
        profileIdentity(query?.state.data),
        // A manual write also updates TanStack's cancellation snapshot.
        (incoming) => query?.setData(incoming, { manual: true }),
      );
      return profile ?? null;
    },
    ...queryOptions,
    ...selection,
    structuralSharing,
    initialData: undefined,
    placeholderData: undefined,
  } as unknown as UseQueryOptions<
    UserProfile<UserClaims> | null,
    Error,
    TData,
    TQueryKey
  >);
  return useAuthResult(
    result,
    Boolean(select),
    queryClient,
    queryHash,
    queryOptions.throwOnError,
  );
}

function userProfileFromResponse<UserClaims extends Claims>(
  payload: UserProfileEndpointResponse<UserClaims>,
): UserProfile<UserClaims> | undefined {
  if (!payload || typeof payload !== 'object') {
    return undefined;
  }

  if ('user' in payload) {
    return isRecord(payload.user)
      ? (payload.user as UserProfile<UserClaims>)
      : undefined;
  }

  return payload as UserProfile<UserClaims>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === 'object');
}
