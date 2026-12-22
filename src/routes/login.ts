import type { Config } from '../config/types';
import type { MondoInstance } from '../core/instance';
import { type HandlerErrorCause, LoginHandlerError } from '../errors/handlers';
import type { CookieStore } from '../http/cookies';
import {
  getAuthorizationRedirectURL,
  NO_STORE_CACHE_CONTROL,
  redirect,
  resolveTrustedRequestOrigin,
  toSafeRedirect,
} from '../http/url';
import { discoverOIDC } from '../oauth/oidc';
import {
  type AuthorizationCodeParams,
  CodeChallengeMethod,
  type OverrideAuthorizationParams,
} from '../oauth/types';
import { NO_PREVIOUS_LOGIN } from '../session/stores/overlay-state';
import { NewStatelessSessionStore } from '../session/stores/stateless-store';
import {
  type AuthVerification,
  transactionStoreFactory,
} from '../transactions/store';
import { redirectToErrorRoute } from './error-route';

type AuthorizationParams = OverrideAuthorizationParams;

export interface LoginOptions {
  /**
   * Override the default authorization parameters for this login request.
   */
  authorization?: Partial<AuthorizationParams>;

  /**
   * URL to return to after login. Overrides the default in {@link BaseConfig.baseURL}.
   */
  returnTo?: string;
}

/**
 * Builds a route handler for the configured login route.
 */
export type LoginHandler = (
  options?: LoginOptions,
) => (req: Request) => Promise<Response>;

/**
 * Creates a login handler bound to one auth client instance.
 *
 * The returned handler accepts only `GET`, validates the request origin
 * against configured trusted hosts, creates PKCE verification state, stores it
 * in a short-lived transaction cookie without clearing any existing session,
 * and redirects with `303 See Other` to the provider authorization URL.
 *
 * @param instance - Validated auth client instance.
 */
export const loginHandlerFactory =
  (instance: MondoInstance) =>
  (options?: LoginOptions) =>
  async (req: Request): Promise<Response> => {
    if (req.method !== 'GET') {
      return new Response(null, {
        status: 405,
        headers: {
          allow: 'GET',
          'cache-control': NO_STORE_CACHE_CONTROL,
        },
      });
    }

    try {
      const url = new URL(req.url);
      const trustedOrigin = resolveTrustedRequestOrigin(instance.config, url);
      if (!trustedOrigin) {
        const error = Object.assign(
          new Error('Request origin is not in the configured trusted hosts.'),
          { status: 400, statusCode: 400 },
        );
        throw error;
      }

      return await handler(
        instance,
        await instance.cookies(),
        buildOptions(
          instance.config,
          options,
          url.searchParams.get('returnTo'),
          trustedOrigin,
        ),
        trustedOrigin,
      );
    } catch (e) {
      if (instance.config.routes.loginError) {
        return redirectToErrorRoute(
          instance.config,
          instance.config.routes.loginError,
          'login_error',
          req.url,
        );
      }

      throw new LoginHandlerError(e as HandlerErrorCause);
    }
  };

async function handler(
  { config }: MondoInstance,
  cookies: CookieStore,
  options?: LoginOptions,
  requestOrigin?: string,
): Promise<Response> {
  const oidc = await import('openid-client');
  const transactionStore = transactionStoreFactory(config, cookies);

  const returnTo = options?.returnTo || requestOrigin || config.baseURL;

  const parameters: AuthorizationCodeParams = {
    redirect_uri: getAuthorizationRedirectURL(config, requestOrigin).toString(),
    ...config.authorization,
    ...(options?.authorization || {}),
    nonce: oidc.randomNonce(),
    state: oidc.randomState(),
    code_challenge_method: CodeChallengeMethod.S256,
    code_challenge: '',
  };

  const codeVerifier = oidc.randomPKCECodeVerifier();
  parameters.code_challenge =
    await oidc.calculatePKCECodeChallenge(codeVerifier);

  const authVerification: AuthVerification = {
    nonce: parameters.nonce,
    state: parameters.state,
    code_verifier: codeVerifier,
    return_to: returnTo,
    response_mode:
      parameters.response_mode ?? config.authorization.response_mode,
  };

  // Explicitly preserve max_age: 0 so immediate re-authentication is enforced.
  if (parameters.max_age !== undefined) {
    authVerification.max_age = parameters.max_age;
  }

  const clientConfig = await discoverOIDC(config);

  const authorizationUrl = oidc.buildAuthorizationUrl(
    clientConfig,
    toAuthorizationUrlParameters(parameters),
  );

  // Cross-site form posts omit SameSite=Lax session cookies. Keep placement
  // hints inside the sealed transaction, never in the redirect. Save only
  // after OIDC discovery and authorization URL construction succeed so failed
  // login starts never leave dead transaction cookies or evict other tabs.
  if (
    authVerification.response_mode === 'form_post' ||
    config.session.cookie.sameSite === 'strict'
  ) {
    const store = new NewStatelessSessionStore(config, () => cookies);
    const previous = await store.replacementSlots(cookies);
    authVerification.slots = previous?.slots ?? 0;
    authVerification.previousTag = previous?.previousTag ?? NO_PREVIOUS_LOGIN;
  }
  await transactionStore.save(authVerification);

  return redirect(authorizationUrl, 303);
}

function toAuthorizationUrlParameters(
  parameters: AuthorizationCodeParams,
): Record<string, string> {
  const authorizationUrlParameters: Record<string, string> = {};

  for (const [key, value] of Object.entries(parameters)) {
    if (value !== undefined) {
      authorizationUrlParameters[key] = String(value);
    }
  }

  return authorizationUrlParameters;
}

/**
 * Merges static login options with a request `returnTo` value.
 *
 * The query string value is treated as untrusted input and must resolve to the
 * same origin as the trusted application or current request.
 */
const buildOptions = (
  config: Config,
  opts?: LoginOptions,
  dangerousReturnTo?: string | undefined | null,
  requestOrigin?: string,
): LoginOptions => {
  const options = { ...opts };

  if (dangerousReturnTo) {
    const safeBaseUrl = new URL(
      options?.authorization?.redirect_uri || requestOrigin || config.baseURL,
    );
    const safeReturnTo = toSafeRedirect(dangerousReturnTo, safeBaseUrl);
    if (safeReturnTo) {
      options.returnTo = safeReturnTo;
    }
  }

  return options;
};
