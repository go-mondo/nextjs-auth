import type { MondoInstance } from '../core/instance';
import { AccessTokenError, AccessTokenErrorCode } from '../errors/access-token';
import type { Session } from '../session/model';
import {
  computeOverlayBinding,
  isOverlayForgotten,
  overlayState,
} from '../session/stores/overlay-state';
import { sessionStoreFactory } from '../session/stores/stateless-store';
import type { Claims, SessionAuthorization } from '../session/types';
import { epoch, isTokenExpired, resolveTokenExpiresAt } from '../session/utils';
import { discoverOIDC } from './oidc';
import {
  isRefreshLineageInvalidated,
  markRefreshLineageInvalidated,
  type PendingRefreshGrant,
  queueAndCommitRefreshGrant,
  RefreshGrantInvalidatedError,
} from './refresh-grant-queue';

type ProviderGrant = PendingRefreshGrant<
  Awaited<ReturnType<typeof import('openid-client').refreshTokenGrant>>
>;

export type AccessTokenResult = {
  /** Bearer token value returned by the identity provider. */
  accessToken: string;

  /** Epoch seconds when the access token expires. */
  expiresAt: number;

  /** Space-delimited scopes granted to the access token. */
  scope?: string;

  /** Token type returned by the identity provider, usually `Bearer`. */
  type?: string;

  /** RFC 8707 resource the access token was requested for, when one was. */
  resource?: string;
};

export type GetAccessTokenOptions = {
  /**
   * Refresh even when the current access token is still valid.
   */
  refresh?: boolean;

  /**
   * Required scopes for the returned access token.
   */
  scopes?: string | Array<string>;

  /**
   * Number of seconds before expiry that should be treated as already expired.
   */
  refreshBeforeExpiresIn?: number;

  /**
   * RFC 8707 resource indicator to request the access token for.
   *
   * A token for a resource is always obtained with a refresh grant and is not
   * stored in the session; the session keeps the sign-in access token.
   */
  resource?: string;
};

export type GetAccessToken = (
  options?: GetAccessTokenOptions,
) => Promise<AccessTokenResult>;

/**
 * Creates a server-side access-token getter bound to one auth client instance.
 *
 * The getter returns the current sealed-cookie access token when it is valid for
 * the requested scopes. If it is expired, explicitly refreshed, or missing the
 * requested scopes, the getter uses the stored refresh token and persists the
 * refreshed authorization payload back to the session cookies.
 *
 * When a `resource` is requested, the getter always refreshes and returns the
 * new token without storing it. Only a rotated refresh token is persisted.
 *
 * @param instance - Validated auth client instance.
 */
export function getAccessTokenFactory<UserClaims extends Claims>(
  instance: MondoInstance,
): GetAccessToken {
  return async (options = {}) => {
    const sessionStore = sessionStoreFactory<UserClaims>(
      instance.config,
      instance.cookies,
    );
    const session = await sessionStore.get();

    if (!session?.user) {
      throw new AccessTokenError(
        AccessTokenErrorCode.MISSING_SESSION,
        'A session is required to get an access token.',
      );
    }

    if (
      session.sid &&
      isOverlayForgotten(
        instance.config,
        computeOverlayBinding(instance.config, 'Refresh', session.sid),
      )
    ) {
      throw new AccessTokenError(
        AccessTokenErrorCode.MISSING_SESSION,
        'A session is required to get an access token.',
      );
    }

    const authorization = session.authorization;
    if (!authorization?.accessToken && !authorization?.refreshToken) {
      throw new AccessTokenError(
        AccessTokenErrorCode.MISSING_ACCESS_TOKEN,
        'The session does not contain an access token.',
      );
    }

    if (
      authorization.refreshToken &&
      isRefreshLineageInvalidated(instance.config, authorization.refreshToken)
    ) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_REFRESH_TOKEN,
        'The refresh token is invalid, expired, or revoked.',
      );
    }

    if (
      authorization.accessToken &&
      canUseAccessToken(authorization, options)
    ) {
      return toAccessTokenResult(authorization);
    }

    if (!authorization.refreshToken) {
      throw new AccessTokenError(
        options.resource !== undefined
          ? AccessTokenErrorCode.MISSING_REFRESH_TOKEN
          : isExpired(authorization, options)
            ? AccessTokenErrorCode.EXPIRED_ACCESS_TOKEN
            : AccessTokenErrorCode.INSUFFICIENT_SCOPE,
        'The access token cannot be refreshed because the session does not contain a refresh token.',
      );
    }

    return refreshAccessToken(instance, session, options);
  };
}

async function refreshAccessToken<UserClaims extends Claims>(
  instance: MondoInstance,
  session: Session<UserClaims>,
  options: GetAccessTokenOptions,
): Promise<AccessTokenResult> {
  const authorization = session.authorization;

  if (!authorization?.refreshToken) {
    throw new AccessTokenError(
      AccessTokenErrorCode.MISSING_REFRESH_TOKEN,
      'The session does not contain a refresh token.',
    );
  }

  return runRefreshGrant(
    instance,
    authorization.refreshToken,
    options,
    overlayState(session).revision,
    (result) =>
      commitRefreshGrant(instance, session, authorization, options, result),
  );
}

async function commitRefreshGrant<UserClaims extends Claims>(
  instance: MondoInstance,
  session: Session<UserClaims>,
  authorization: SessionAuthorization,
  options: GetAccessTokenOptions,
  { tokens, refreshToken, revision, markPersisted }: ProviderGrant,
): Promise<AccessTokenResult> {
  const persist = async (
    update: SessionAuthorization,
    rotationOnly = false,
  ) => {
    const state = overlayState(session);
    state.grantRevision = revision;
    state.rotationOnly = rotationOnly;
    await persistAuthorization(instance, session, update);
    // A rotation can be written even when scope or expiry validation fails.
    markPersisted();
  };
  const persistRotation = async () => {
    if (refreshToken !== authorization.refreshToken) {
      await persist({ ...authorization, refreshToken }, true);
    }
  };

  if (!tokens.access_token) {
    await persistRotation();
    throw new AccessTokenError(
      AccessTokenErrorCode.FAILED_REFRESH_GRANT,
      'The refresh grant did not return an access token.',
    );
  }

  const now = epoch();
  const requestedScopes = normalizeScopes(options.scopes);
  const grantedScope =
    tokens.scope !== undefined
      ? tokens.scope
      : requestedScopes !== undefined
        ? requestedScopes
        : authorization.scope;

  const refreshedAuthorization: SessionAuthorization = {
    accessToken: tokens.access_token,
    expiresAt: resolveTokenExpiresAt(tokens.expires_in, now),
    scope: grantedScope,
    refreshToken,
    type: tokens.token_type ?? authorization.type,
  };

  // Reject already-expired or invalid-lifetime refresh results (zero skew)
  // before returning or overwriting a valid session token, while preserving
  // any legitimate refresh-token rotation.
  if (isTokenExpired(refreshedAuthorization.expiresAt, 0, now)) {
    await persistRotation();

    throw new AccessTokenError(
      AccessTokenErrorCode.FAILED_REFRESH_GRANT,
      'The refresh grant returned an already-expired access token.',
    );
  }

  // Verify required scopes on every refresh, including resource grants.
  // Always persist a legitimate refresh-token rotation first so the session
  // does not lose its active refresh token.
  if (!hasScopes(grantedScope, options.scopes)) {
    await persistRotation();

    throw new AccessTokenError(
      AccessTokenErrorCode.INSUFFICIENT_SCOPE,
      'The refreshed access token does not include the required scopes.',
    );
  }

  if (options.resource !== undefined) {
    // Resource tokens are not stored: the single authorization cookie keeps
    // the sign-in token. Only a rotated refresh token must be persisted.
    await persistRotation();

    return {
      ...toAccessTokenResult(refreshedAuthorization),
      resource: options.resource,
    };
  }

  const baselineScope =
    authorization.scope ?? instance.config.authorization.scope;
  if (
    requestedScopes !== undefined &&
    isNarrowedScope(baselineScope, grantedScope)
  ) {
    await persistRotation();
    return toAccessTokenResult(refreshedAuthorization);
  }

  await persist(refreshedAuthorization);

  return toAccessTokenResult(refreshedAuthorization);
}

async function runRefreshGrant(
  instance: MondoInstance,
  storedRefreshToken: string,
  options: GetAccessTokenOptions,
  storedRevision: number,
  commit: (result: ProviderGrant) => Promise<AccessTokenResult>,
) {
  const oidc = await loadOpenIdClient();

  try {
    return await queueAndCommitRefreshGrant(
      instance.config,
      storedRefreshToken,
      async (refreshToken) => {
        try {
          return await oidc.refreshTokenGrant(
            await discoverOIDC(instance.config),
            refreshToken,
            getRefreshParameters(options),
          );
        } catch (error) {
          const isDefaultRefresh =
            options.resource === undefined &&
            normalizeScopes(options.scopes) === undefined;
          if (
            isDefaultRefresh &&
            error instanceof oidc.ResponseBodyError &&
            error.error === 'invalid_grant'
          ) {
            markRefreshLineageInvalidated(instance.config, refreshToken);
          }
          throw error;
        }
      },
      storedRevision,
      commit,
    );
  } catch (error) {
    if (error instanceof AccessTokenError) {
      throw error;
    }

    if (error instanceof RefreshGrantInvalidatedError) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_REFRESH_TOKEN,
        'The refresh token is invalid, expired, or revoked.',
        error,
      );
    }

    if (
      error instanceof oidc.ResponseBodyError &&
      error.error === 'invalid_grant'
    ) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_REFRESH_TOKEN,
        'The refresh token is invalid, expired, or revoked.',
        error,
      );
    }

    if (
      error instanceof oidc.ResponseBodyError &&
      error.error === 'invalid_target'
    ) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_TARGET,
        'The requested resource is invalid or not available to this session.',
        error,
      );
    }

    if (
      error instanceof oidc.ResponseBodyError &&
      error.error === 'invalid_scope'
    ) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INSUFFICIENT_SCOPE,
        'The requested scopes were refused by the authorization server.',
        error,
      );
    }

    throw new AccessTokenError(
      AccessTokenErrorCode.FAILED_REFRESH_GRANT,
      'The refresh grant failed.',
      error instanceof Error ? error : undefined,
    );
  }
}

let openIdClient: Promise<typeof import('openid-client')> | undefined;

/**
 * Loads `openid-client` once and shares the import between concurrent
 * refreshes.
 */
function loadOpenIdClient() {
  openIdClient ??= import('openid-client');
  return openIdClient;
}

async function persistAuthorization<UserClaims extends Claims>(
  instance: MondoInstance,
  session: Session<UserClaims>,
  authorization: SessionAuthorization,
): Promise<void> {
  session.authorization = authorization;

  try {
    const store = sessionStoreFactory<UserClaims>(
      instance.config,
      instance.cookies,
    );
    if (store.updateAuthorization) {
      await store.updateAuthorization(session);
    } else {
      await store.set(session);
    }
  } catch (error) {
    if (error instanceof RefreshGrantInvalidatedError) {
      throw error;
    }
    throw new AccessTokenError(
      AccessTokenErrorCode.FAILED_SESSION_UPDATE,
      'The refreshed authorization could not be saved to the session. Get access tokens where cookies can be set, such as a route handler or server action.',
      error instanceof Error ? error : undefined,
    );
  }
}

function canUseAccessToken(
  authorization: SessionAuthorization,
  options: GetAccessTokenOptions,
): boolean {
  return (
    options.resource === undefined &&
    options.refresh !== true &&
    !isExpired(authorization, options) &&
    hasScopes(authorization.scope, options.scopes)
  );
}

function isExpired(
  authorization: SessionAuthorization,
  options: GetAccessTokenOptions,
): boolean {
  return isTokenExpired(
    authorization.expiresAt,
    options.refreshBeforeExpiresIn ?? 60,
  );
}

function hasScopes(
  grantedScope: string | undefined,
  requiredScopes: string | Array<string> | undefined,
): boolean {
  const required = normalizeScopes(requiredScopes);
  if (!required) {
    return true;
  }

  const granted = new Set((grantedScope ?? '').split(/\s+/).filter(Boolean));
  return required
    .split(/\s+/)
    .filter(Boolean)
    .every((scope) => granted.has(scope));
}

function isNarrowedScope(
  previousScope: string | undefined,
  grantedScope: string | undefined,
): boolean {
  const previous = (previousScope ?? '').split(/\s+/).filter(Boolean);
  if (previous.length === 0) {
    return false;
  }
  const granted = new Set((grantedScope ?? '').split(/\s+/).filter(Boolean));
  return previous.some((scope) => !granted.has(scope));
}

function getRefreshParameters(
  options: GetAccessTokenOptions,
): URLSearchParams | undefined {
  const scope = normalizeScopes(options.scopes);
  if (!scope && options.resource === undefined) {
    return undefined;
  }

  const params = new URLSearchParams();
  if (scope) {
    params.set('scope', scope);
  }
  if (options.resource !== undefined) {
    params.set('resource', options.resource);
  }
  return params;
}

function normalizeScopes(scopes: string | Array<string> | undefined) {
  if (Array.isArray(scopes)) {
    return scopes.join(' ').trim() || undefined;
  }

  return scopes?.trim() || undefined;
}

function toAccessTokenResult(
  authorization: SessionAuthorization,
): AccessTokenResult {
  return {
    accessToken: authorization.accessToken,
    expiresAt: authorization.expiresAt,
    scope: authorization.scope,
    type: authorization.type,
  };
}
