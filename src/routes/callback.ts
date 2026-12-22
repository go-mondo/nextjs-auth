import type * as oidc from 'openid-client';
import type { MondoInstance } from '../core/instance';
import {
  CallbackHandlerError,
  type HandlerErrorCause,
} from '../errors/handlers';
import {
  MismatchedStateParamError,
  MissingStateCookieError,
  MissingStateParamError,
} from '../errors/state';
import {
  hasControlCharacters,
  isHttpsOrLoopbackUrl,
  isTrustedOrigin,
  NO_STORE_CACHE_CONTROL,
  redirect,
  resolveTrustedRequestOrigin,
  toSafeRedirect,
} from '../http/url';
import { discoverOIDC } from '../oauth/oidc';
import { decodeJwt, fromTokenEndpointResponse } from '../session/model';
import { overlayState } from '../session/stores/overlay-state';
import { sessionStoreFactory } from '../session/stores/stateless-store';
import type { SessionStoreInterface } from '../session/stores/types';
import type { Claims, IdTokenClaims } from '../session/types';
import { epoch } from '../session/utils';
import {
  type TransactionStore,
  transactionStoreFactory,
} from '../transactions/store';
import { redirectToErrorRoute } from './error-route';

/** Maximum body size accepted for `form_post` OIDC callbacks (64 KB). */
const MAX_CALLBACK_BODY_BYTES = 64 * 1024;

/** Clock tolerance (in seconds) matching openid-client's 30s default when validating `auth_time` against `max_age`. */
const AUTH_TIME_CLOCK_TOLERANCE_SECONDS = 30;

export interface CallbackOptions {
  /**
   * Additional parameters sent to the token endpoint during code exchange.
   */
  tokenParameters?: URLSearchParams | Record<string, string>;
}

type AuthorizationErrorResponse = {
  error: string;
};

/**
 * Builds a route handler for the configured callback route.
 */
export type CallbackHandler = (
  options?: CallbackOptions,
) => (req: Request) => Promise<Response>;

/**
 * Creates a callback handler bound to one auth client instance.
 *
 * The returned handler validates the request host, HTTP method, response mode,
 * unambiguous parameters, PKCE, state, nonce, and optional `max_age`, exchanges
 * the code for tokens, stores the bound sealed session cookies, and redirects
 * back to `returnTo` with `303 See Other`.
 *
 * @param instance - Validated auth client instance.
 */
export const callbackHandlerFactory =
  <UserClaims extends Claims>(instance: MondoInstance) =>
  (options?: CallbackOptions) =>
  async (req: Request): Promise<Response> => {
    const method = req.method.toUpperCase();
    if (method !== 'GET' && method !== 'POST') {
      return new Response(null, {
        status: 405,
        headers: {
          allow: 'GET, POST',
          'cache-control': NO_STORE_CACHE_CONTROL,
        },
      });
    }

    try {
      const trustedOrigin = resolveTrustedRequestOrigin(
        instance.config,
        req.url,
      );
      if (!trustedOrigin) {
        throw badRequest(
          'Callback request origin is not in the configured trusted hosts.',
        );
      }

      const cookieStore = await instance.cookies();
      const requestUrl = await parseCallbackRequestUrl(req, method);

      return await handler<UserClaims>(
        instance,
        requestUrl,
        method,
        transactionStoreFactory(instance.config, cookieStore),
        sessionStoreFactory<UserClaims>(instance.config, () => cookieStore),
        options,
      );
    } catch (e) {
      if (instance.config.routes.callbackError) {
        return redirectToErrorRoute(
          instance.config,
          instance.config.routes.callbackError,
          'callback_error',
          req.url,
        );
      }

      throw new CallbackHandlerError(e as HandlerErrorCause);
    }
  };

async function parseCallbackRequestUrl(
  req: Request,
  method: 'GET' | 'POST',
): Promise<URL> {
  const originalUrl = new URL(req.url);
  const requestUrl = new URL(originalUrl.origin + originalUrl.pathname);

  if (method === 'GET') {
    copyUniqueParams(originalUrl.searchParams, requestUrl.searchParams);
    assertUnambiguousParams(requestUrl.searchParams);
    return requestUrl;
  }

  // `form_post` callbacks must carry parameters exclusively in the form body.
  if (originalUrl.search !== '') {
    throw badRequest(
      'Callback POST requests must not include query string parameters.',
    );
  }

  const contentType = req.headers.get('content-type')?.toLowerCase() ?? '';
  const mime = contentType.split(';', 1)[0]?.trim() ?? '';
  if (mime !== 'application/x-www-form-urlencoded') {
    throw badRequest(
      'Callback POST requests must use application/x-www-form-urlencoded.',
    );
  }

  const bodyText = await readBoundedCallbackBody(req, MAX_CALLBACK_BODY_BYTES);
  const formParams = new URLSearchParams(bodyText);
  copyUniqueParams(formParams, requestUrl.searchParams);
  assertUnambiguousParams(requestUrl.searchParams);

  return requestUrl;
}

function copyUniqueParams(
  source: URLSearchParams,
  target: URLSearchParams,
): void {
  const seen = new Set<string>();
  for (const [key, value] of source.entries()) {
    if (seen.has(key)) {
      throw badRequest(`Duplicate callback parameter "${key}" is not allowed.`);
    }
    seen.add(key);
    target.set(key, value);
  }
}

function assertUnambiguousParams(params: URLSearchParams): void {
  if (params.has('code') && params.has('error')) {
    throw badRequest(
      'Callback response must not include both code and error parameters.',
    );
  }
}

async function readBoundedCallbackBody(
  req: Request,
  maxBytes: number,
): Promise<string> {
  const declaredLength = req.headers.get('content-length');
  if (declaredLength !== null) {
    const parsedLength = Number(declaredLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      throw badRequest(
        'Callback request body exceeds the maximum allowed size.',
      );
    }
  }

  if (!req.body) {
    return '';
  }

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw badRequest(
          'Callback request body exceeds the maximum allowed size.',
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

async function handler<UserClaims extends Claims>(
  { config }: MondoInstance,
  requestUrl: URL,
  method: 'GET' | 'POST',
  transactionStore: TransactionStore,
  sessionStore: SessionStoreInterface<UserClaims>,
  options?: CallbackOptions,
): Promise<Response> {
  const oidc = await import('openid-client');

  const state = requestUrl.searchParams.get('state');
  if (!state) {
    const hasActive = await transactionStore.hasActiveTransactions();
    if (!hasActive) {
      transactionStore.destroy();
      throw new MissingStateCookieError();
    }
    throw new MissingStateParamError();
  }

  const consumed = await transactionStore.consume(state);
  if (consumed.status === 'missing') {
    throw new MissingStateCookieError();
  }
  if (consumed.status === 'mismatch') {
    throw new MismatchedStateParamError();
  }

  const authVerification = consumed.transaction;
  const expectedResponseMode =
    authVerification.response_mode ?? config.authorization.response_mode;
  const expectedMethod = expectedResponseMode === 'form_post' ? 'POST' : 'GET';
  if (method !== expectedMethod) {
    throw badRequest(
      `Callback HTTP method ${method} does not match expected response_mode "${expectedResponseMode}".`,
    );
  }

  const authorizationError = getAuthorizationError(requestUrl);
  if (authorizationError) {
    if (config.routes.authorizationError) {
      return redirectToErrorRoute(
        config,
        config.routes.authorizationError,
        authorizationError.error,
        requestUrl,
      );
    }
    return authorizationErrorResponse(authorizationError);
  }

  const clientConfig = await discoverOIDC(config);

  const tokens: oidc.TokenEndpointResponse = await oidc.authorizationCodeGrant(
    clientConfig,
    requestUrl,
    {
      pkceCodeVerifier: authVerification.code_verifier,
      expectedState: authVerification.state,
      expectedNonce: authVerification.nonce,
      idTokenExpected: true,
      maxAge: authVerification.max_age,
    },
    options?.tokenParameters,
  );

  if (authVerification.max_age !== undefined) {
    validateAuthTime(tokens.id_token, authVerification.max_age);
  }

  const session = fromTokenEndpointResponse<UserClaims>(tokens);
  if (authVerification.slots !== undefined) {
    overlayState(session).loginSlots = authVerification.slots;
    overlayState(session).previousTag = authVerification.previousTag;
  }
  // Configured return paths may be relative. Resolve them on the validated
  // callback origin, and re-verify absolute destinations against trusted origins.
  const target = authVerification.return_to || config.baseURL;
  const destination = resolveCallbackDestination(
    config,
    target,
    requestUrl.origin,
  );
  if (!destination) throw badRequest('Invalid login return destination.');
  const response = redirect(destination, 303);
  await sessionStore.set(session);
  return response;
}

function resolveCallbackDestination(
  config: MondoInstance['config'],
  target: string,
  requestOrigin: string,
): string | undefined {
  if (hasControlCharacters(target)) {
    return undefined;
  }

  const sameOrigin = toSafeRedirect(target, new URL(requestOrigin));
  if (sameOrigin) {
    return sameOrigin;
  }

  if (!URL.canParse(target)) {
    return undefined;
  }

  const parsed = new URL(target);
  if (
    !isHttpsOrLoopbackUrl(parsed) ||
    !isTrustedOrigin(config, parsed.origin)
  ) {
    return undefined;
  }

  return parsed.toString();
}

function validateAuthTime(idToken: string | undefined, maxAge: number): void {
  if (!idToken) {
    throw badRequest('Missing ID token for max_age verification.');
  }

  const claims = decodeJwt<IdTokenClaims>(idToken);
  if (
    typeof claims.auth_time !== 'number' ||
    !Number.isFinite(claims.auth_time)
  ) {
    throw badRequest(
      'Missing or invalid auth_time claim in ID token when max_age was requested.',
    );
  }

  const now = epoch();
  if (now - claims.auth_time > maxAge + AUTH_TIME_CLOCK_TOLERANCE_SECONDS) {
    throw badRequest(
      'ID token auth_time is too old for the requested max_age.',
    );
  }
}

function getAuthorizationError(
  requestUrl: URL,
): AuthorizationErrorResponse | undefined {
  const error = requestUrl.searchParams.get('error');

  if (!error) {
    return undefined;
  }

  return { error };
}

function authorizationErrorResponse({
  error,
}: AuthorizationErrorResponse): Response {
  const message =
    error === 'access_denied'
      ? 'You did not grant permission to continue. You can close this page and try again when you are ready.'
      : 'We could not finish the authorization request. Please close this page and try again.';
  const title =
    error === 'access_denied'
      ? 'Sign-in was not completed'
      : 'Sign-in could not be completed';
  const popupScript =
    error === 'access_denied' ? authorizationErrorPopupScript({ error }) : '';

  return new Response(
    `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>${escapeHtml(title)}</title>
  </head>
  <body>
    <main>
      <h1>${escapeHtml(title)}</h1>
      <p>${escapeHtml(message)}</p>
    </main>
    ${popupScript}
  </body>
</html>`,
    {
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': NO_STORE_CACHE_CONTROL,
      },
      status: error === 'access_denied' ? 403 : 400,
    },
  );
}

function authorizationErrorPopupScript({
  error,
}: AuthorizationErrorResponse): string {
  return `<script>
(() => {
  if (!window.opener || window.opener.closed) return;
  window.opener.postMessage(${escapeScriptJson({
    type: 'mondo-auth:authorization-error',
    error,
  })}, window.location.origin);
  window.close();
})();
</script>`;
}

function badRequest(
  message: string,
): Error & { status: number; statusCode: number } {
  return Object.assign(new Error(message), { status: 400, statusCode: 400 });
}

function escapeHtml(value: string): string {
  return value.replace(
    /[&<>"']/g,
    (char) =>
      ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;',
      })[char] as string,
  );
}

function escapeScriptJson(value: unknown): string {
  return JSON.stringify(value).replace(
    /[<>&]/g,
    (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`,
  );
}
