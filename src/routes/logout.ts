import type { Config } from '../config/types';
import type { MondoInstance } from '../core/instance';
import { type HandlerErrorCause, LogoutHandlerError } from '../errors/handlers';
import {
  NO_STORE_CACHE_CONTROL,
  pathOrURLToURL,
  redirect,
  resolveTrustedRequestOrigin,
  toSafeRedirect,
  verifySameOriginRequest,
} from '../http/url';
import { discoverOIDC } from '../oauth/oidc';
import { invalidateRefreshToken } from '../oauth/refresh-grant-queue';
import { sessionStoreFactory } from '../session/stores/stateless-store';
import type { SessionStoreInterface } from '../session/stores/types';
import type { Claims } from '../session/types';

/**
 * Options for clearing the local session and choosing the post-logout redirect.
 */
export interface LogoutOptions {
  /**
   * Application path to return to after logout. A request's `returnTo` query value overrides it for an app-only
   * logout, but not for single logout: the provider only returns to registered URIs.
   */
  returnTo?: string;

  /**
   * If set to `true`, the logout also signs the user out of the identity provider: the browser is sent to its
   * end session endpoint (OpenID Connect RP-Initiated Logout 1.0) with the session's ID token when it has one, and
   * comes back to `returnTo` (or the post-logout redirect route), which must be one of the app's registered
   * post-logout redirect URIs. A provider that can't be reached, or has no end session endpoint, gets an app-only
   * logout instead.
   * If set to `false`, the user will only be logged out from the application.
   * Defaults to `false`.
   */
  singleLogOut?: boolean;
}

/**
 * Builds a route handler for the configured logout route.
 */
export type LogoutHandler = (
  options?: LogoutOptions,
) => (req: Request) => Promise<Response>;

/**
 * Creates a logout handler bound to one auth client instance.
 *
 * Logging out is a `POST` from a trusted application origin (a form), never a
 * `GET`: a link or image on any site could otherwise log the user out. The
 * handler destroys the session cookies, cancels any in-flight refresh-token
 * rotation, revokes the latest refresh token at the provider, and redirects
 * with `303 See Other` either to the configured application URL or, for single
 * logout, through the provider's end session endpoint.
 *
 * @param instance - Validated auth client instance.
 */
export const logoutHandlerFactory =
  <UserClaims extends Claims>(instance: MondoInstance): LogoutHandler =>
  (options?: LogoutOptions) =>
  async (req: Request): Promise<Response> => {
    const refused = refusal(instance.config, req);
    if (refused) return refused;
    try {
      const url = new URL(req.url);
      const trustedOrigin = resolveTrustedRequestOrigin(instance.config, url);
      if (!trustedOrigin) {
        return new Response(null, {
          status: 403,
          headers: { 'cache-control': NO_STORE_CACHE_CONTROL },
        });
      }

      return await handler<UserClaims>(
        instance,
        sessionStoreFactory<UserClaims>(instance.config, instance.cookies),
        trustedOrigin,
        options,
        safeReturnTo(trustedOrigin, url.searchParams.get('returnTo')),
      );
    } catch (e) {
      throw new LogoutHandlerError(e as HandlerErrorCause);
    }
  };

/**
 * Why a request may not log out, answered: it isn't a `POST`, or it didn't come
 * from a trusted application origin.
 */
function refusal(config: Config, req: Request): Response | undefined {
  if (req.method !== 'POST') {
    return new Response(null, {
      status: 405,
      headers: { allow: 'POST', 'cache-control': NO_STORE_CACHE_CONTROL },
    });
  }
  if (!verifySameOriginRequest(config, req)) {
    return new Response(null, {
      status: 403,
      headers: { 'cache-control': NO_STORE_CACHE_CONTROL },
    });
  }
  return undefined;
}

/** How long logout waits on the provider (discovery and revocation together) before redirecting without it. */
const PROVIDER_DEADLINE_MS = 5_000;

async function handler<UserClaims extends Claims>(
  { config }: MondoInstance,
  sessionCache: SessionStoreInterface<UserClaims>,
  requestOrigin: string,
  options?: LogoutOptions,
  requestReturnTo?: string,
): Promise<Response> {
  // Relative to the validated trusted host the user logged out on (preview deployments, other trusted hosts).
  const registeredReturnURL = pathOrURLToURL(
    config,
    options?.returnTo || config.routes.postLogoutRedirect,
    requestOrigin,
  );
  // Single logout always returns to the registered URI, even when it falls back to an app-only logout.
  const returnURL =
    requestReturnTo && !options?.singleLogOut
      ? new URL(requestReturnTo)
      : registeredReturnURL;

  // An expired session's tokens may still be valid at the provider.
  const session = await sessionCache.get({ includeExpired: true });
  await sessionCache.delete();

  const storedRefreshToken = session?.authorization?.refreshToken;
  if (!storedRefreshToken && !options?.singleLogOut) {
    return redirect(returnURL, 303);
  }

  // The session is already gone from the browser, so the provider is best effort: one that fails or is slow doesn't
  // keep the user logged in, or waiting.
  const deadline = startDeadline(PROVIDER_DEADLINE_MS);
  try {
    // Coordinate with any in-flight refresh rotation so the newest rotated token
    // is revoked and delayed refresh responses cannot resurrect credentials.
    const refreshToken = storedRefreshToken
      ? ((await deadline.race(
          invalidateRefreshToken(config, storedRefreshToken),
        )) ?? storedRefreshToken)
      : undefined;

    const oidc = await import('openid-client');
    const provider = await deadline.race(discoverOIDC(config));
    if (!provider) return redirect(returnURL, 303);

    // Revoked (RFC 7009) so it can't outlive the session it was issued to.
    if (refreshToken) {
      await deadline.race(
        oidc.tokenRevocation(provider, refreshToken, {
          token_type_hint: 'refresh_token',
        }),
      );
    }

    if (
      !options?.singleLogOut ||
      !provider.serverMetadata().end_session_endpoint
    ) {
      return redirect(returnURL, 303);
    }

    const idToken = session?.authentication?.idToken;
    let endSessionURL: URL;
    try {
      endSessionURL = oidc.buildEndSessionUrl(provider, {
        ...(idToken && { id_token_hint: idToken }),
        post_logout_redirect_uri: registeredReturnURL.href,
      });
    } catch {
      // An endpoint openid-client won't use, such as http:// off localhost.
      return redirect(returnURL, 303);
    }
    return redirect(endSessionURL, 303);
  } finally {
    deadline.clear();
  }
}

/**
 * A deadline that work can be raced against: `race` settles with the work's value, or `undefined` once the work
 * fails or the deadline passes.
 */
function startDeadline(ms: number) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const passed = new Promise<undefined>((resolve) => {
    timer = setTimeout(resolve, ms, undefined);
  });
  return {
    race: <T>(work: Promise<T>): Promise<T | undefined> =>
      Promise.race([work.catch(() => undefined), passed]),
    clear: () => clearTimeout(timer),
  };
}

/**
 * Resolves a request's `returnTo` query value, untrusted input that must resolve to the trusted request origin.
 */
const safeReturnTo = (
  requestOrigin: string,
  dangerousReturnTo: string | null,
): string | undefined =>
  dangerousReturnTo
    ? toSafeRedirect(dangerousReturnTo, new URL(requestOrigin))
    : undefined;
