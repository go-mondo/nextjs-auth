import { ConfigError } from '../errors/config';
import { DEFAULT_ROUTES } from './routes';
import schema from './schema';
import type {
  Config,
  CookieConfig,
  PartialConfig,
  SessionConfig,
  TransactionConfig,
} from './types';
import { bool, num } from './utils';

/**
 * Reads configuration from environment variables and explicit overrides, then
 * validates the merged result with the Zod schema.
 *
 * ### Required
 *
 * - `MONDO_SECRET`: See {@link Config.secret}.
 * - `MONDO_ISSUER_BASE_URL`: See {@link Config.issuerBaseURL}.
 * - `APP_BASE_URL`: See {@link Config.baseURL}.
 * - `MONDO_CLIENT_ID`: See {@link Config.clientId}.
 * - `MONDO_CLIENT_SECRET`: See {@link Config.clientSecret}.
 *
 * ### Optional
 *
 * - `MONDO_TRUSTED_HOSTS`: Comma-separated list of additional trusted hosts or
 *   origins (e.g. `*.previews.example.com`). See {@link Config.trustedHosts}.
 * - `NEXT_PUBLIC_LOGIN_ROUTE`: See {@link Config.routes}.
 * - `NEXT_PUBLIC_SESSION_ROUTE`: See {@link Config.routes}.
 * - `NEXT_PUBLIC_ACCESS_TOKEN_ROUTE`: See {@link Config.routes}.
 * - `CALLBACK_ROUTE`: See {@link Config.routes}.
 * - `LOGOUT_ROUTE`: See {@link Config.routes}.
 * - `SESSION_ROUTE`: See {@link Config.routes}.
 * - `ACCESS_TOKEN_ROUTE`: See {@link Config.routes}. Set to `"false"` to
 *   disable browser access-token delivery.
 * - `AUTHORIZATION_ERROR_ROUTE`: See {@link Config.routes}.
 * - `LOGIN_ERROR_ROUTE`: See {@link Config.routes}.
 * - `CALLBACK_ERROR_ROUTE`: See {@link Config.routes}.
 * - `POST_LOGOUT_REDIRECT_ROUTE`: See {@link Config.routes}.
 * - `MONDO_AUDIENCE`: See {@link Config.authorization}.
 * - `MONDO_SCOPE`: See {@link Config.authorization}.
 * - `MONDO_SESSION_NAME`: See {@link SessionConfig.name}.
 * - `MONDO_SESSION_IDLE_DURATION`: See {@link SessionConfig.idleDuration}.
 * - `MONDO_SESSION_ABSOLUTE_DURATION`: See
 *   {@link SessionConfig.absoluteDuration}.
 * - `MONDO_COOKIE_DOMAIN`: See {@link CookieConfig.domain}.
 * - `MONDO_COOKIE_PATH`: See {@link CookieConfig.path}.
 * - `MONDO_COOKIE_SECURE`: See {@link CookieConfig.secure}.
 * - `MONDO_COOKIE_SAME_SITE`: See {@link CookieConfig.sameSite}.
 * - `MONDO_TRANSACTION_COOKIE_NAME`: See {@link TransactionConfig.name}.
 * - `MONDO_TRANSACTION_TTL`: See {@link TransactionConfig.ttl}.
 * - `MONDO_TRANSACTION_COOKIE_DOMAIN`: See {@link CookieConfig.domain}.
 * - `MONDO_TRANSACTION_COOKIE_PATH`: See {@link CookieConfig.path}.
 * - `MONDO_TRANSACTION_COOKIE_SECURE`: See {@link CookieConfig.secure}.
 * - `MONDO_TRANSACTION_COOKIE_SAME_SITE`: See {@link CookieConfig.sameSite}.
 *
 * @param params - Optional explicit configuration overrides.
 * @throws {@link ConfigError} when required values are missing or invalid.
 */
export const getConfig = (params: PartialConfig = {}): Config => {
  const MONDO_SECRET = process.env.MONDO_SECRET || undefined;
  const MONDO_ISSUER_BASE_URL = envString(process.env.MONDO_ISSUER_BASE_URL);
  const APP_BASE_URL =
    envString(process.env.APP_BASE_URL) ||
    envString(process.env.NEXT_PUBLIC_APP_BASE_URL);
  const MONDO_TRUSTED_HOSTS = envString(process.env.MONDO_TRUSTED_HOSTS);
  const MONDO_CLIENT_ID = envString(process.env.MONDO_CLIENT_ID);
  const MONDO_CLIENT_SECRET = process.env.MONDO_CLIENT_SECRET || undefined;
  const MONDO_AUDIENCE = envString(process.env.MONDO_AUDIENCE);
  const MONDO_SCOPE = envString(process.env.MONDO_SCOPE);

  const CALLBACK_ROUTE = envString(process.env.CALLBACK_ROUTE);
  const LOGOUT_ROUTE = envString(process.env.LOGOUT_ROUTE);
  const SESSION_ROUTE = envString(process.env.SESSION_ROUTE);
  const NEXT_PUBLIC_SESSION_ROUTE = envString(
    process.env.NEXT_PUBLIC_SESSION_ROUTE,
  );
  const ACCESS_TOKEN_ROUTE = envString(process.env.ACCESS_TOKEN_ROUTE);
  const NEXT_PUBLIC_ACCESS_TOKEN_ROUTE = envString(
    process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE,
  );
  const AUTHORIZATION_ERROR_ROUTE = envString(
    process.env.AUTHORIZATION_ERROR_ROUTE,
  );
  const LOGIN_ERROR_ROUTE = envString(process.env.LOGIN_ERROR_ROUTE);
  const CALLBACK_ERROR_ROUTE = envString(process.env.CALLBACK_ERROR_ROUTE);
  const POST_LOGOUT_REDIRECT_ROUTE = envString(
    process.env.POST_LOGOUT_REDIRECT_ROUTE,
  );

  const MONDO_SESSION_NAME = envString(process.env.MONDO_SESSION_NAME);
  const MONDO_SESSION_IDLE_DURATION = process.env.MONDO_SESSION_IDLE_DURATION;
  const MONDO_SESSION_ABSOLUTE_DURATION =
    process.env.MONDO_SESSION_ABSOLUTE_DURATION;
  const MONDO_SESSION_COOKIE_DOMAIN = envString(
    process.env.MONDO_COOKIE_DOMAIN,
  );
  const MONDO_SESSION_COOKIE_PATH = envString(process.env.MONDO_COOKIE_PATH);
  const MONDO_SESSION_COOKIE_SECURE = process.env.MONDO_COOKIE_SECURE;
  const MONDO_SESSION_COOKIE_SAME_SITE = envString(
    process.env.MONDO_COOKIE_SAME_SITE,
  );

  const MONDO_TRANSACTION_NAME = envString(
    process.env.MONDO_TRANSACTION_COOKIE_NAME,
  );
  const MONDO_TRANSACTION_TTL = process.env.MONDO_TRANSACTION_TTL;
  const MONDO_TRANSACTION_COOKIE_DOMAIN = envString(
    process.env.MONDO_TRANSACTION_COOKIE_DOMAIN,
  );
  const MONDO_TRANSACTION_COOKIE_PATH = envString(
    process.env.MONDO_TRANSACTION_COOKIE_PATH,
  );
  const MONDO_TRANSACTION_COOKIE_SAME_SITE = envString(
    process.env.MONDO_TRANSACTION_COOKIE_SAME_SITE,
  );
  const MONDO_TRANSACTION_COOKIE_SECURE =
    process.env.MONDO_TRANSACTION_COOKIE_SECURE;

  const trimmedBaseURL = APP_BASE_URL?.trim();
  const baseURL =
    trimmedBaseURL &&
    !trimmedBaseURL.includes('://') &&
    !trimmedBaseURL.startsWith('//')
      ? `https://${trimmedBaseURL}`
      : trimmedBaseURL;

  const trustedHosts =
    params.trustedHosts ??
    (MONDO_TRUSTED_HOSTS
      ? MONDO_TRUSTED_HOSTS.split(',')
          .map((host) => host.trim())
          .filter(Boolean)
      : undefined);

  const accessTokenRoute =
    params.routes?.accessToken !== undefined
      ? params.routes.accessToken
      : (parseAccessTokenRoute(ACCESS_TOKEN_ROUTE) ??
        parseAccessTokenRoute(NEXT_PUBLIC_ACCESS_TOKEN_ROUTE) ??
        DEFAULT_ROUTES.accessToken);

  const result = schema.safeParse({
    secret: MONDO_SECRET,
    issuerBaseURL: MONDO_ISSUER_BASE_URL,
    baseURL: baseURL,
    clientId: MONDO_CLIENT_ID,
    clientSecret: MONDO_CLIENT_SECRET,
    ...definedOnly(params),
    trustedHosts,
    authorization: {
      response_type: 'code',
      audience: MONDO_AUDIENCE,
      scope: MONDO_SCOPE,
      ...definedOnly(params.authorization),
    },
    session: {
      name: MONDO_SESSION_NAME,
      idleDuration: duration(MONDO_SESSION_IDLE_DURATION),
      absoluteDuration: num(MONDO_SESSION_ABSOLUTE_DURATION),
      ...definedOnly(params.session),
      cookie: {
        domain: MONDO_SESSION_COOKIE_DOMAIN,
        path: MONDO_SESSION_COOKIE_PATH || '/',
        secure: bool(MONDO_SESSION_COOKIE_SECURE),
        sameSite: MONDO_SESSION_COOKIE_SAME_SITE as
          | 'lax'
          | 'strict'
          | 'none'
          | undefined,
        ...definedOnly(params.session?.cookie),
      },
    },
    routes: {
      callback:
        params.routes?.callback ?? (CALLBACK_ROUTE || DEFAULT_ROUTES.callback),
      login:
        params.routes?.login ??
        (envString(process.env.NEXT_PUBLIC_LOGIN_ROUTE) ||
          DEFAULT_ROUTES.login),
      logout: params.routes?.logout ?? (LOGOUT_ROUTE || DEFAULT_ROUTES.logout),
      session:
        params.routes?.session ??
        (SESSION_ROUTE || NEXT_PUBLIC_SESSION_ROUTE || DEFAULT_ROUTES.session),
      accessToken: accessTokenRoute,
      authorizationError:
        params.routes?.authorizationError ??
        (AUTHORIZATION_ERROR_ROUTE || undefined),
      loginError: params.routes?.loginError ?? (LOGIN_ERROR_ROUTE || undefined),
      callbackError:
        params.routes?.callbackError ?? (CALLBACK_ERROR_ROUTE || undefined),
      postLogoutRedirect:
        params.routes?.postLogoutRedirect ??
        (POST_LOGOUT_REDIRECT_ROUTE || DEFAULT_ROUTES.postLogoutRedirect),
    },
    transaction: {
      name: MONDO_TRANSACTION_NAME,
      ttl: num(MONDO_TRANSACTION_TTL),
      ...definedOnly(params.transaction),
      cookie: {
        domain: MONDO_TRANSACTION_COOKIE_DOMAIN,
        path: MONDO_TRANSACTION_COOKIE_PATH || '/',
        secure: bool(MONDO_TRANSACTION_COOKIE_SECURE),
        sameSite: MONDO_TRANSACTION_COOKIE_SAME_SITE as
          | 'lax'
          | 'strict'
          | 'none'
          | undefined,
        ...definedOnly(params.transaction?.cookie),
      },
    },
  });

  if (!result.success) {
    throw new ConfigError(result.error.issues);
  }

  return result.data;
};

function envString(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  return trimmed ? trimmed : undefined;
}

function definedOnly<T extends Record<string, unknown>>(
  value: T | undefined,
): Partial<T> {
  if (!value) {
    return {};
  }
  const defined: Partial<T> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (entry !== undefined) {
      (defined as Record<string, unknown>)[key] = entry;
    }
  }
  return defined;
}

function duration(value: string | undefined): number | false | undefined {
  const trimmed = value?.trim();
  if (!trimmed) {
    return undefined;
  }

  return Number.isNaN(Number(trimmed))
    ? (bool(trimmed) as false)
    : num(trimmed);
}

function parseAccessTokenRoute(
  value: string | undefined,
): string | false | undefined {
  if (!value) {
    return undefined;
  }
  const normalized = value.trim().toLowerCase();
  if (
    normalized === 'false' ||
    normalized === 'disabled' ||
    normalized === 'off'
  ) {
    return false;
  }
  return value;
}
