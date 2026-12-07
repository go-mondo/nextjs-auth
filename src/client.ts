import { NextResponse } from 'next/server.js';
import {
  type GetAccessTokenOptions,
  getAccessTokenFactory,
} from './oauth/access-token';
import type { PartialConfig } from './config/types';
import type { MondoInstance } from './core/instance';
import { getConfig } from './config/config';
import { cookies } from 'next/headers.js';
import { HttpCookieStore } from './http/cookies';
import { dispatchAuth, type HandleAuthOptions } from './routes/dispatch';
export type { HandleAuthOptions } from './routes/dispatch';
import {
  type CallbackOptions,
  callbackHandlerFactory,
} from './routes/callback';
import { type LoginOptions, loginHandlerFactory } from './routes/login';
import { type LogoutOptions, logoutHandlerFactory } from './routes/logout';
import { type SessionOptions, sessionHandlerFactory } from './routes/session';
import {
  type AccessTokenOptions,
  accessTokenHandlerFactory,
} from './routes/access-token';
import { sessionStoreFactory } from './session/stores/stateless-store';
import type { Claims } from './session/types';

/**
 * Options for protecting requests from Next.js `proxy.ts`.
 */
export type ProxyOptions = {
  /**
   * Paths that should pass through without an authenticated session.
   */
  publicPaths?: Array<string | RegExp>;

  /**
   * A route-specific return URL override for unauthenticated redirects.
   */
  returnTo?: string | ((request: Request) => string | Promise<string>);
};

/**
 * Modern entry point for applications. Create one instance in `src/lib/auth.ts`,
 * then reuse it from route handlers, server code, and `proxy.ts`.
 *
 * @typeParam UserClaims - App-specific claims expected on `session.user`.
 */
export class MondoAuthClient<UserClaims extends Claims = Claims> {
  private instance?: MondoInstance;
  private readonly configOverrides?: PartialConfig;

  /**
   * Creates a client. Configuration is validated lazily the first time it is
   * needed so importing the client is safe before Next.js loads environment
   * files.
   *
   * @param config - Optional explicit config. Environment variables provide the
   * remaining values.
   */
  constructor(config?: PartialConfig) {
    this.configOverrides = config;
  }

  /**
   * Validated auth configuration used by this client.
   */
  get config() {
    return this.getInstance().config;
  }

  /**
   * Returns one route handler that serves all configured auth routes.
   *
   * Mount this from a catch-all route such as
   * `src/app/auth/[...auth]/route.ts`.
   */
  handleAuth(options: HandleAuthOptions<UserClaims> = {}) {
    return async (request: Request) =>
      dispatchAuth(this.getInstance(), request, options);
  }

  /**
   * Creates a route handler that starts the OIDC login redirect.
   */
  handleLogin(options?: LoginOptions) {
    return loginHandlerFactory(this.getInstance())(options);
  }

  /**
   * Creates a route handler that completes the OIDC callback.
   */
  handleCallback(options?: CallbackOptions) {
    return callbackHandlerFactory<UserClaims>(this.getInstance())(options);
  }

  /**
   * Creates a route handler that logs out, answering only a `POST` from the app's own pages (a form, never a link).
   * It clears the local session, revokes the session's refresh token at the provider, and with `singleLogOut`
   * also signs the user out of the provider.
   */
  handleLogout(options?: LogoutOptions) {
    return logoutHandlerFactory<UserClaims>(this.getInstance())(options);
  }

  /**
   * Creates a route handler that returns the current session as JSON.
   */
  handleSession(options?: SessionOptions<UserClaims>) {
    return sessionHandlerFactory<UserClaims>(this.getInstance())(options);
  }

  /**
   * Creates a route handler that returns or refreshes the current access token.
   */
  handleAccessToken(options?: AccessTokenOptions) {
    return accessTokenHandlerFactory<UserClaims>(this.getInstance())(options);
  }

  /**
   * Reads the current sealed-cookie session in server code.
   */
  getSession = async () => {
    return sessionStoreFactory<UserClaims>(this.config, cookies).get();
  };

  /**
   * Returns the current access token, refreshing with the stored refresh token
   * when the token is expired or missing required scopes.
   */
  getAccessToken = (options?: GetAccessTokenOptions) => {
    return getAccessTokenFactory<UserClaims>(this.getInstance())(options);
  };

  /**
   * Drop this into `proxy.ts` to protect matched routes and keep idle sessions
   * fresh at the request boundary.
   */
  proxy = async (
    request: Request,
    options: ProxyOptions = {},
  ): Promise<Response | undefined> => {
    const url = new URL(request.url);

    if (isAuthRoute(url.pathname, this.config.routes)) {
      return undefined;
    }

    if (isPublicPath(url.pathname, options.publicPaths)) {
      return undefined;
    }

    const response = NextResponse.next();
    const sessionStore = sessionStoreFactory<UserClaims>(
      this.config,
      () => new HttpCookieStore(request, response),
    );
    const session = await sessionStore.get();

    if (!session?.user) {
      const returnTo =
        typeof options.returnTo === 'function'
          ? await options.returnTo(request)
          : options.returnTo || `${url.pathname}${url.search}`;

      return NextResponse.redirect(
        new URL(
          `${this.config.routes.login}?returnTo=${encodeURIComponent(returnTo)}`,
          url.origin,
        ),
      );
    }

    await sessionStore.touch();
    return response;
  };

  private getInstance(): MondoInstance {
    this.instance ??= { config: getConfig(this.configOverrides), cookies };
    return this.instance;
  }
}

/**
 * Creates a configured Mondo auth client.
 *
 * @typeParam UserClaims - App-specific claims expected on `session.user`.
 * @param config - Optional explicit config. Environment variables provide the
 * remaining values.
 */
export function createAuth<UserClaims extends Claims = Claims>(
  config?: PartialConfig,
) {
  return new MondoAuthClient<UserClaims>(config);
}

type AuthRoutes = MondoInstance['config']['routes'];

function isAuthRoute(pathname: string, routes: AuthRoutes): boolean {
  return [
    routes.login,
    routes.callback,
    routes.logout,
    routes.session,
    routes.accessToken,
    routes.authorizationError,
    routes.loginError,
    routes.callbackError,
  ]
    .filter((route): route is string => Boolean(route))
    .includes(pathname);
}

function isPublicPath(
  pathname: string,
  publicPaths: ProxyOptions['publicPaths'] = [],
): boolean {
  return publicPaths.some((path) =>
    typeof path === 'string' ? pathname.startsWith(path) : path.test(pathname),
  );
}
