import type { Configuration } from 'openid-client';
import type { Config } from '../config/types';
import type { MondoInstance } from '../core/instance';
import { type HandlerErrorCause, LogoutHandlerError } from '../errors/handlers';
import { pathOrURLToURL, redirect, toSafeRedirect } from '../http/url';
import { discoverOIDC } from '../oauth/oidc';
import { sessionStoreFactory } from '../session/stores/stateless-store';
import type { SessionStoreInterface } from '../session/stores/types';
import type { Claims } from '../session/types';

/**
 * Options for clearing the local session and choosing the post-logout redirect.
 */
export interface LogoutOptions {
  /**
   * Application path to return to after logout.
   */
  returnTo?: string;

  /**
   * If set to `true`, the logout also signs the user out of the identity provider: the browser is sent to its
   * end session endpoint (OpenID Connect RP-Initiated Logout 1.0) with the session's ID token, and comes back to
   * `returnTo`, which must be one of the app's registered post-logout redirect URIs.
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
 * Logging out is a `POST` from the app's own pages (a form), never a `GET`: a link or image on any site could
 * otherwise log the user out. The handler destroys the session cookies, revokes the session's refresh token at the
 * provider, and redirects either to the configured application URL or, for single logout, through the provider's
 * end session endpoint.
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

      return await handler<UserClaims>(
        instance,
        sessionStoreFactory<UserClaims>(instance.config, instance.cookies),
        buildOptions(
          instance.config,
          options,
          url.searchParams.get('returnTo'),
        ),
      );
    } catch (e) {
      throw new LogoutHandlerError(e as HandlerErrorCause);
    }
  };

/**
 * Why a request may not log out, answered: it isn't a `POST`, or a browser says it came from another origin.
 */
function refusal(config: Config, req: Request): Response | undefined {
  if (req.method !== 'POST') {
    return new Response(null, {
      status: 405,
      headers: { allow: 'POST', 'cache-control': 'no-store' },
    });
  }
  const origin = req.headers.get('origin');
  if (origin !== null && origin !== new URL(config.baseURL).origin) {
    return new Response(null, {
      status: 403,
      headers: { 'cache-control': 'no-store' },
    });
  }
  return undefined;
}

async function handler<UserClaims extends Claims>(
  { config }: MondoInstance,
  sessionCache: SessionStoreInterface<UserClaims>,
  options?: LogoutOptions,
): Promise<Response> {
  const returnURL = pathOrURLToURL(
    config,
    options?.returnTo || config.routes.postLogoutRedirect,
  );

  const session = await sessionCache.get();
  await sessionCache.delete();

  const refreshToken = session?.authorization?.refreshToken;
  const idToken = options?.singleLogOut
    ? session?.authentication?.idToken
    : undefined;
  if (!refreshToken && !idToken) return redirect(returnURL, 303);

  const oidc = await import('openid-client');
  const provider = await discoverOIDC(config);
  if (refreshToken) await revoke(oidc, provider, refreshToken);
  if (!idToken) return redirect(returnURL, 303);

  return redirect(
    oidc.buildEndSessionUrl(provider, {
      id_token_hint: idToken,
      post_logout_redirect_uri: returnURL.href,
    }),
    303,
  );
}

/**
 * Revokes `refreshToken` (RFC 7009), so it can't outlive the session it was issued to. The session is already gone
 * from the browser, so a provider that can't be reached doesn't keep the user logged in.
 */
async function revoke(
  oidc: typeof import('openid-client'),
  provider: Configuration,
  refreshToken: string,
): Promise<void> {
  try {
    await oidc.tokenRevocation(provider, refreshToken, {
      token_type_hint: 'refresh_token',
    });
  } catch {
    // Best effort: see above.
  }
}

/**
 * Merges static logout options with a request `returnTo` value.
 *
 * The query string value is treated as untrusted input and must resolve to the
 * configured application origin.
 */
const buildOptions = (
  config: Config,
  opts?: LogoutOptions,
  dangerousReturnTo?: string | undefined | null,
): LogoutOptions => {
  const options = { ...opts };

  if (dangerousReturnTo) {
    const safeBaseUrl = new URL(config.baseURL);
    options.returnTo = toSafeRedirect(dangerousReturnTo, safeBaseUrl);
  }

  return options;
};
