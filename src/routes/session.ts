import type { MondoInstance } from '../core/instance';
import {
  NO_STORE_CACHE_CONTROL,
  verifySameOriginGetRequest,
} from '../http/url';
import { type Session, toPublicSession } from '../session/model';
import { sessionStoreFactory } from '../session/stores/stateless-store';
import type { SessionStoreInterface } from '../session/stores/types';
import type { Claims } from '../session/types';

export interface SessionOptions<UserClaims extends Claims = Claims> {
  /**
   * Whether this route should also roll the session expiry forward.
   *
   * Defaults to `true`.
   */
  touch?: boolean;

  /**
   * Transform the session prior to returning it.
   *
   * Returning an empty value (`undefined`, `null`, `false`, `""`, or `{}`)
   * fails closed instead of falling back to the raw session.
   *
   * @param session - Current session, or `undefined` when missing or expired.
   */
  transform?: (session: Session<UserClaims> | undefined) => unknown;
}

/**
 * Builds a route handler for the configured session route.
 */
export type SessionHandler<UserClaims extends Claims = Claims> = (
  options?: SessionOptions<UserClaims>,
) => (req: Request) => Promise<Response>;

/**
 * Creates a session handler bound to one auth client instance.
 *
 * The returned handler reads the sealed session cookies and returns only safe
 * public user claims and timestamps by default (never access, refresh, or ID
 * tokens), or a 401 response when the session is missing or expired.
 *
 * @param instance - Validated auth client instance.
 */
export const sessionHandlerFactory =
  <UserClaims extends Claims>(instance: MondoInstance) =>
  (options?: SessionOptions<UserClaims>) =>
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

    if (!verifySameOriginGetRequest(instance.config, req)) {
      return Response.json(
        {
          error: 'ERR_FORBIDDEN',
          error_description: 'Cross-origin request rejected.',
        },
        {
          status: 403,
          headers: { 'cache-control': NO_STORE_CACHE_CONTROL },
        },
      );
    }

    return await handler<UserClaims>(
      sessionStoreFactory<UserClaims>(instance.config, instance.cookies),
      options,
    );
  };

async function handler<UserClaims extends Claims>(
  sessionStore: SessionStoreInterface<UserClaims>,
  options?: SessionOptions<UserClaims>,
): Promise<Response> {
  const session = await (options?.touch !== false
    ? sessionStore.touch()
    : sessionStore.get());

  if (!session) {
    return Response.json(
      {
        error: 'SessionNotFound',
        error_description: 'Session does not exist or has expired',
      },
      {
        status: 401,
        statusText: 'Unauthorized',
        headers: { 'cache-control': NO_STORE_CACHE_CONTROL },
      },
    );
  }

  const result = options?.transform
    ? options.transform(session)
    : toPublicSession(session);

  if (isEmptyProjection(result)) {
    return Response.json(
      {
        error: 'SessionNotFound',
        error_description: 'Session response is not available.',
      },
      {
        status: 403,
        headers: { 'cache-control': NO_STORE_CACHE_CONTROL },
      },
    );
  }

  return Response.json(result, {
    headers: { 'cache-control': NO_STORE_CACHE_CONTROL },
  });
}

function isEmptyProjection(value: unknown): boolean {
  if (
    value === undefined ||
    value === null ||
    value === false ||
    value === ''
  ) {
    return true;
  }

  if (
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.keys(value).length === 0
  ) {
    return true;
  }

  return false;
}
