import { cookies } from 'next/headers.js';
import { NextResponse } from 'next/server.js';
import { getConfig } from './config/config';
import type { Config, PartialConfig } from './config/types';
import type { MondoInstance } from './core/instance';
import { HttpCookieStore } from './http/cookies';
import {
  NO_STORE_CACHE_CONTROL,
  resolveTrustedRequestOrigin,
  toSafeRedirect,
} from './http/url';
import {
  type GetAccessTokenOptions,
  getAccessTokenFactory,
} from './oauth/access-token';
import {
  type AccessTokenOptions,
  accessTokenHandlerFactory,
} from './routes/access-token';
import {
  type CallbackOptions,
  callbackHandlerFactory,
} from './routes/callback';
import { dispatchAuth, type HandleAuthOptions } from './routes/dispatch';
import { type LoginOptions, loginHandlerFactory } from './routes/login';
import { type LogoutOptions, logoutHandlerFactory } from './routes/logout';
import { type SessionOptions, sessionHandlerFactory } from './routes/session';
import { sessionStoreFactory } from './session/stores/stateless-store';
import type { Claims } from './session/types';

export type {
  AccessTokenOptions,
  CallbackOptions,
  HandleAuthOptions,
  LoginOptions,
  LogoutOptions,
  SessionOptions,
};

/**
 * Options for protecting requests from Next.js `proxy.ts`.
 */
export type ProxyOptions = {
  /**
   * Paths that should pass through without an authenticated session.
   *
   * - `'/'` matches only the home page (`/`).
   * - Other string paths match the exact path and path-segment descendants
   *   (for example, `'/pricing'` matches `'/pricing'` and `'/pricing/pro'`,
   *   not `'/pricing-admin'`).
   * - Regular expressions are tested directly against `pathname`.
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
  get config(): Config {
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
   *
   * Unauthenticated safe navigations (`GET`/`HEAD`) redirect with `303 See Other`
   * to the login route; unauthenticated unsafe methods (`POST`, `PUT`, `PATCH`,
   * `DELETE`, etc.) receive `401 Unauthorized` so request bodies are never
   * forwarded to the login route or identity provider.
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
      const method = request.method.toUpperCase();
      if (method !== 'GET' && method !== 'HEAD') {
        return Response.json(
          {
            error: 'SessionNotFound',
            error_description: 'Authentication required.',
          },
          {
            status: 401,
            headers: { 'cache-control': NO_STORE_CACHE_CONTROL },
          },
        );
      }

      const redirectOrigin =
        resolveTrustedRequestOrigin(this.config, url) ??
        new URL(this.config.baseURL).origin;
      const rawReturnTo =
        typeof options.returnTo === 'function'
          ? await options.returnTo(request)
          : options.returnTo || `${url.pathname}${url.search}`;
      const safeReturnTo =
        toSafeRedirect(rawReturnTo, new URL(redirectOrigin)) ?? redirectOrigin;
      const returnToParam = safeReturnTo.startsWith(redirectOrigin)
        ? safeReturnTo.slice(redirectOrigin.length) || '/'
        : '/';

      const redirectResponse = NextResponse.redirect(
        new URL(
          `${this.config.routes.login}?returnTo=${encodeURIComponent(returnToParam)}`,
          redirectOrigin,
        ),
        303,
      );
      redirectResponse.headers.set('cache-control', NO_STORE_CACHE_CONTROL);
      return redirectResponse;
    }

    await sessionStore.touch();
    response.headers.set('cache-control', NO_STORE_CACHE_CONTROL);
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
    .filter(
      (route): route is string => typeof route === 'string' && route.length > 0,
    )
    .includes(pathname);
}

function isPublicPath(
  pathname: string,
  publicPaths: ProxyOptions['publicPaths'] = [],
): boolean {
  const decoded = normalizePublicPathname(pathname);
  if (decoded === undefined) {
    return false;
  }

  return publicPaths.some(
    (path) =>
      matchesPublicPath(pathname, path) && matchesPublicPath(decoded, path),
  );
}

function normalizePublicPathname(pathname: string): string | undefined {
  if (/%2e|%2f|%5c|\\/i.test(pathname)) {
    return undefined;
  }

  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return undefined;
  }

  if (decoded.includes('\\')) {
    return undefined;
  }

  const segments = decoded.split('/');
  if (segments.some((segment) => segment === '.' || segment === '..')) {
    return undefined;
  }

  return decoded;
}

function matchesPublicPath(pathname: string, path: string | RegExp): boolean {
  if (typeof path !== 'string') {
    path.lastIndex = 0;
    return path.test(pathname);
  }

  if (path === '/') {
    return pathname === '/';
  }

  const base = path.replace(/\/+$/, '');
  if (!base) {
    return false;
  }

  return pathname === base || pathname.startsWith(`${base}/`);
}
