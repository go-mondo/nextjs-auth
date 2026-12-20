import {
  type QueryKey,
  type UseQueryOptions,
  type UseQueryResult,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';
import { useEffect } from 'react';
import { getPublicSessionRoute } from '../config/routes';
import type { Claims, UserProfile } from '../session/types';
import {
  markSessionActive,
  subscribeAuthStateChange,
  trackUserSubject,
} from './auth-sync';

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
 * All normal TanStack Query options are supported except `queryFn` and
 * `queryKey`, which are owned by the hook. Pass `queryKey` here to override the
 * default key.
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
  const { request, route = getPublicSessionRoute() } = options;
  const response = await fetch(route, {
    credentials: 'same-origin',
    ...request,
  });

  if (response.status === 401 || response.status === 403) {
    trackUserSubject(null);
    return undefined;
  }

  if (!response.ok) {
    throw new Error(`Unable to load the current user (${response.status}).`);
  }

  const profile = userProfileFromResponse<UserClaims>(
    (await response.json()) as UserProfileEndpointResponse<UserClaims>,
  );

  if (profile) {
    markSessionActive();
  }

  const subject =
    profile && typeof (profile as Record<string, unknown>).sub === 'string'
      ? ((profile as Record<string, unknown>).sub as string)
      : null;
  trackUserSubject(subject);

  return profile;
}

/**
 * TanStack Query hook for the currently authenticated user profile.
 *
 * Apps must provide a `QueryClientProvider` above this hook. The hook reads the
 * app's local session endpoint, stores `null` as the TanStack Query cache value
 * when signed out (mapping back to `undefined` at the hook boundary so Query v5
 * accepts 401 refetches and clears cached profiles cleanly), and invalidates
 * cached profile data on logout or identity change events across tabs.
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
  const serializedKey = serializeQueryKey(resolvedQueryKey);

  // biome-ignore lint/correctness/useExhaustiveDependencies: serializedKey tracks structural changes to resolvedQueryKey
  useEffect(() => {
    return subscribeAuthStateChange((event) => {
      if (event.reason === 'logout' || event.reason === 'identity-change') {
        queryClient.setQueryData<UserProfile<UserClaims> | null>(
          resolvedQueryKey,
          null,
        );
        void queryClient.invalidateQueries({
          queryKey: resolvedQueryKey,
          exact: true,
        });
        // Remove only inactive token queries so mounted useAccessToken observers
        // can cleanly reset and refetch via their own listener.
        queryClient.removeQueries({
          queryKey: ['mondo-auth', 'access-token'],
          type: 'inactive',
        });
      }
    });
  }, [queryClient, serializedKey]);

  return useQuery({
    queryKey: resolvedQueryKey,
    queryFn: async () =>
      (await fetchUserProfile<UserClaims>({ request, route })) ?? null,
    select: (data: UserProfile<UserClaims> | null) => {
      const normalized = data ?? undefined;
      return userSelect ? userSelect(normalized) : (normalized as TData);
    },
    ...queryOptions,
  } as unknown as UseQueryOptions<
    UserProfile<UserClaims> | null,
    Error,
    TData,
    TQueryKey
  >);
}

function serializeQueryKey(queryKey: QueryKey): string {
  try {
    return JSON.stringify(queryKey);
  } catch {
    return String(queryKey);
  }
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
