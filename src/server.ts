import { AuthError } from './errors/auth';
import { getConfig } from './config/config';
import type { PartialConfig } from './config/types';
import { HttpCookieStore } from './http/cookies';
import { dispatchAuth, type HandleAuthOptions } from './routes/dispatch';
import type { Claims } from './session/types';

export type { HandleAuthOptions } from './routes/dispatch';

/** Mount on a same-origin server using the Fetch Request and Response APIs. */
export function createAuthHandler<UserClaims extends Claims = Claims>(
  settings?: PartialConfig,
  options: HandleAuthOptions<UserClaims> = {},
): (request: Request) => Promise<Response> {
  const config = getConfig(settings);
  const routes: HandleAuthOptions<UserClaims> = {
    ...options,
    session: {
      ...options.session,
      transform:
        options.session?.transform ??
        ((session) =>
          session && {
            user: session.user,
            issuedAt: session.issuedAt,
            updatedAt: session.updatedAt,
            expiresAt: session.expiresAt,
          }),
    },
  };

  return async (request) => {
    const outgoing = new Response();
    const store = new HttpCookieStore(request, outgoing);
    const instance = { config, cookies: () => store };
    if (request.method !== 'GET' && request.method !== 'POST') {
      return new Response(null, {
        status: 405,
        headers: { allow: 'GET, POST', 'cache-control': 'no-store' },
      });
    }
    const response = await dispatchAuth(instance, request, routes).catch(
      (error: unknown) => {
        // Return pending cookie deletions even when a callback is refused.
        if (error instanceof AuthError) {
          const status = error.status ?? 500;
          const isErrorStatus =
            Number.isInteger(status) && status >= 400 && status <= 599;
          return Response.json(
            { error: error.code },
            { status: isErrorStatus ? status : 500 },
          );
        }
        throw error;
      },
    );
    response.headers.set('cache-control', 'no-store');
    for (const cookie of outgoing.headers.getSetCookie()) {
      response.headers.append('set-cookie', cookie);
    }
    return response;
  };
}
