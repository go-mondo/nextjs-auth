import { redirect } from '../http/url';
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
import { discoverOIDC } from '../oauth/oidc';
import { fromTokenEndpointResponse } from '../session/model';
import { sessionStoreFactory } from '../session/stores/stateless-store';
import type { SessionStoreInterface } from '../session/stores/types';
import type { Claims } from '../session/types';
import {
  type TransactionStore,
  transactionStoreFactory,
} from '../transactions/store';
import { redirectToErrorRoute } from './error-route';

export interface CallbackOptions {
  /**
   * Additional parameters sent to the token endpoint during code exchange.
   */
  tokenParameters?: URLSearchParams | Record<string, string>;
}

type AuthorizationErrorResponse = {
  error: string;
  error_description?: string;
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
 * The returned handler verifies PKCE, state, and nonce, exchanges the code for
 * tokens, stores the sealed session cookies, and redirects back to `returnTo`.
 *
 * @param instance - Validated auth client instance.
 */
export const callbackHandlerFactory =
  <UserClaims extends Claims>(instance: MondoInstance) =>
  (options?: CallbackOptions) =>
  async (req: Request): Promise<Response> => {
    const redirectStatus = req.method === 'POST' ? 303 : 307;
    try {
      const cookieStore = await instance.cookies();
      const requestUrl = await getCallbackRequestUrl(req);

      return await handler<UserClaims>(
        instance,
        requestUrl,
        redirectStatus,
        transactionStoreFactory(instance.config, cookieStore),
        sessionStoreFactory<UserClaims>(instance.config, instance.cookies),
        options,
      );
    } catch (e) {
      if (instance.config.routes.callbackError) {
        return redirectToErrorRoute(
          instance.config,
          instance.config.routes.callbackError,
          'callback_error',
          redirectStatus,
        );
      }

      throw new CallbackHandlerError(e as HandlerErrorCause);
    }
  };

async function getCallbackRequestUrl(req: Request): Promise<URL> {
  const requestUrl = new URL(req.url);
  const contentType = req.headers.get('content-type')?.toLowerCase() || '';

  if (
    req.method.toUpperCase() !== 'POST' ||
    !contentType.includes('application/x-www-form-urlencoded')
  ) {
    return requestUrl;
  }

  const form = await req.formData();

  for (const [key, value] of form) {
    if (typeof value === 'string') {
      requestUrl.searchParams.set(key, value);
    }
  }

  return requestUrl;
}

async function handler<UserClaims extends Claims>(
  { config }: MondoInstance,
  requestUrl: URL,
  redirectStatus: 303 | 307,
  transactionStore: TransactionStore,
  sessionStore: SessionStoreInterface<UserClaims>,
  options?: CallbackOptions,
): Promise<Response> {
  const oidc = await import('openid-client');
  const authVerification = await transactionStore.read();
  if (!authVerification) {
    throw new MissingStateCookieError();
  }

  verifyState(requestUrl, authVerification.state);
  const authorizationError = getAuthorizationError(requestUrl);
  if (authorizationError) {
    if (config.routes.authorizationError) {
      return redirectToErrorRoute(
        config,
        config.routes.authorizationError,
        authorizationError.error,
        redirectStatus,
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

  const session = await fromTokenEndpointResponse<UserClaims>(tokens);
  if (session) {
    await sessionStore.set(session);
  }

  return redirect(authVerification.return_to || config.baseURL, redirectStatus);
}

function getAuthorizationError(
  requestUrl: URL,
): AuthorizationErrorResponse | undefined {
  const error = requestUrl.searchParams.get('error');

  if (!error) {
    return undefined;
  }

  const errorDescription = requestUrl.searchParams.get('error_description');

  return {
    error,
    ...(errorDescription ? { error_description: errorDescription } : {}),
  };
}

function verifyState(requestUrl: URL, expectedState: string): void {
  const state = requestUrl.searchParams.get('state');

  if (!state) {
    throw new MissingStateParamError();
  }

  if (state !== expectedState) {
    throw new MismatchedStateParamError();
  }
}

function authorizationErrorResponse({
  error,
  error_description,
}: AuthorizationErrorResponse): Response {
  const message =
    error === 'access_denied'
      ? 'You did not grant permission to continue. You can close this page and try again when you are ready.'
      : 'We could not finish the authorization request. Please close this page and try again.';
  const title =
    error === 'access_denied'
      ? 'Sign-in was not completed'
      : 'Sign-in could not be completed';
  const detail =
    error === 'access_denied' ? undefined : error_description || error;
  const popupScript =
    error === 'access_denied'
      ? authorizationErrorPopupScript({ error, error_description })
      : '';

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
      ${detail ? `<p>${escapeHtml(detail)}</p>` : ''}
    </main>
    ${popupScript}
  </body>
</html>`,
    {
      headers: {
        'content-type': 'text/html; charset=utf-8',
      },
      status: error === 'access_denied' ? 403 : 400,
    },
  );
}

function authorizationErrorPopupScript({
  error,
  error_description,
}: AuthorizationErrorResponse): string {
  return `<script>
(() => {
  if (!window.opener || window.opener.closed) return;
  window.opener.postMessage(${escapeScriptJson({
    type: 'mondo-auth:authorization-error',
    error,
    error_description,
  })}, window.location.origin);
  window.close();
})();
</script>`;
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
