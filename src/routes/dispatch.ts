import type { MondoInstance } from '../core/instance';
import { NO_STORE_CACHE_CONTROL } from '../http/url';
import type { Claims } from '../session/types';
import {
  type AccessTokenOptions,
  accessTokenHandlerFactory,
} from './access-token';
import { type CallbackOptions, callbackHandlerFactory } from './callback';
import { type LoginOptions, loginHandlerFactory } from './login';
import { type LogoutOptions, logoutHandlerFactory } from './logout';
import { type SessionOptions, sessionHandlerFactory } from './session';

/**
 * Route-level options used by the mounted auth routes.
 *
 * Each property customizes the matching built-in route while keeping the same
 * default route mounting behavior.
 */
export type HandleAuthOptions<UserClaims extends Claims = Claims> = {
  /** Options applied to the login route. */
  login?: LoginOptions;

  /** Options applied to the callback route. */
  callback?: CallbackOptions;

  /** Options applied to the logout route. */
  logout?: LogoutOptions;

  /** Options applied to the session JSON route. */
  session?: SessionOptions<UserClaims>;

  /**
   * Options applied to the access-token JSON route, or `false` to disable
   * browser token delivery in server-only applications.
   */
  accessToken?: AccessTokenOptions | false;
};

export async function dispatchAuth<UserClaims extends Claims>(
  instance: MondoInstance,
  request: Request,
  options: HandleAuthOptions<UserClaims>,
): Promise<Response> {
  const { pathname } = new URL(request.url);
  const { routes } = instance.config;

  if (pathname === routes.login) {
    return loginHandlerFactory(instance)(options.login)(request);
  }

  if (pathname === routes.callback) {
    return callbackHandlerFactory<UserClaims>(instance)(options.callback)(
      request,
    );
  }

  if (pathname === routes.logout) {
    return logoutHandlerFactory<UserClaims>(instance)(options.logout)(request);
  }

  if (pathname === routes.session) {
    return sessionHandlerFactory<UserClaims>(instance)(options.session)(
      request,
    );
  }

  if (
    routes.accessToken !== false &&
    options.accessToken !== false &&
    pathname === routes.accessToken
  ) {
    return accessTokenHandlerFactory<UserClaims>(instance)(options.accessToken)(
      request,
    );
  }

  return Response.json(
    {
      error: 'NotFound',
      error_description: 'No Mondo auth route is configured for this path.',
    },
    {
      status: 404,
      headers: { 'cache-control': NO_STORE_CACHE_CONTROL },
    },
  );
}
