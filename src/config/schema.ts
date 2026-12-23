import { serialize } from 'cookie';
import { z } from 'zod';
import {
  hasControlCharacters,
  isHttpsOrLoopbackUrl,
  isLoopbackHost,
} from '../http/url';

const HOST_COOKIE_PREFIX = '__Host-';
const SECURE_COOKIE_PREFIX = '__Secure-';
const COOKIE_TOKEN_REGEX = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const COOKIE_DOMAIN_REGEX = /^\.?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$/;
const POSITIVE_INTEGER_KEY_REGEX = /^[1-9]\d*$/;
const COOKIE_LIMIT_BYTES = 4096;
const MIN_COOKIE_VALUE_ROOM_BYTES = 256;

/** Default idle session timeout: 24 hours. */
export const DEFAULT_SESSION_IDLE_DURATION = 24 * 60 * 60;

/** Default hard maximum session lifetime from login: 7 days. */
export const DEFAULT_SESSION_ABSOLUTE_DURATION = 7 * 24 * 60 * 60;

/** Maximum configurable absolute session lifetime: 365 days. */
export const MAX_SESSION_ABSOLUTE_DURATION = 365 * 24 * 60 * 60;

/** Default login transaction lifetime: 10 minutes. */
export const DEFAULT_TRANSACTION_TTL = 10 * 60;

/** Maximum configurable login transaction lifetime: 1 hour. */
export const MAX_TRANSACTION_TTL = 60 * 60;

const RelativePathSchema = z
  .string()
  .startsWith('/', 'Must start with "/".')
  .refine((value) => !value.includes('//'), 'Must not contain "//".')
  .refine(
    (value) => !hasControlCharacters(value) && !/[\\?#;\s]/.test(value),
    'Must not contain control characters, backslashes, query, fragment, semicolons, or whitespace.',
  )
  .refine((value) => {
    try {
      const parsed = new URL(value, 'https://example.invalid');
      return (
        parsed.origin === 'https://example.invalid' &&
        parsed.pathname === value &&
        parsed.search === '' &&
        parsed.hash === ''
      );
    } catch {
      return false;
    }
  }, 'Must be a valid application-relative path.')
  .describe(
    'An application-relative path, such as "/auth/login". Double slashes are not allowed.',
  );

const HttpsOrLoopbackUrlSchema = z
  .string()
  .trim()
  .refine(
    (value) =>
      !hasControlCharacters(value) &&
      !value.includes('?') &&
      !value.includes('#') &&
      !value.includes('\\') &&
      /^https?:\/\/[^/]/i.test(value),
    'Must be a valid https:// URL (or http:// on loopback) without query strings, fragments, backslashes, or control characters.',
  )
  .url()
  .refine((value) => {
    try {
      const parsed = new URL(value);
      return (
        isHttpsOrLoopbackUrl(parsed) &&
        parsed.search === '' &&
        parsed.hash === ''
      );
    } catch {
      return false;
    }
  }, 'Must use https:// (http:// is allowed only for localhost, 127.0.0.1, or [::1]) and must not include credentials, query strings, or fragments.')
  .transform((value) => value.replace(/\/+$/, ''))
  .describe(
    'An absolute HTTPS URL (or HTTP on loopback for local development). Trailing slashes are removed after parsing.',
  );

const BaseUrlSchema = HttpsOrLoopbackUrlSchema.refine((value) => {
  try {
    return new URL(value).pathname === '/';
  } catch {
    return false;
  }
}, 'baseURL must be an origin without a path component.').transform(
  (value) => new URL(value).origin,
);

const TrustedHostSchema = z
  .string()
  .trim()
  .min(1, 'Trusted host must not be empty.')
  .refine((value) => {
    const stripped = value.replace(/^https?:\/\//i, '');
    return !hasControlCharacters(stripped) && !/[\s/?#@\\]/.test(stripped);
  }, 'Trusted host must be a host, wildcard host, or origin without path, query, credentials, backslashes, or whitespace.')
  .refine((value) => {
    const normalized = value.toLowerCase();
    const hasScheme = normalized.includes('://');
    if (hasScheme) {
      if (!/^https?:\/\//.test(normalized)) {
        return false;
      }
      const scheme = normalized.startsWith('https://') ? 'https:' : 'http:';
      const hostPart = normalized.slice(scheme.length + 2);
      if (!isValidHostPattern(hostPart)) {
        return false;
      }
      if (scheme === 'http:') {
        // Only allow http:// for explicit loopback hosts, never wildcards.
        if (hostPart.startsWith('*.')) {
          return false;
        }
        try {
          return isLoopbackHost(new URL(`http://${hostPart}`).hostname);
        } catch {
          return false;
        }
      }
      return true;
    }

    return isValidHostPattern(normalized);
  }, 'Trusted host must be a valid host, "*.domain" pattern, or https:// origin (http:// only for loopback).');

function isValidHostPattern(hostPart: string): boolean {
  if (!hostPart || hostPart.includes('@') || hostPart.includes('\\')) {
    return false;
  }

  if (hostPart.startsWith('*.')) {
    const suffix = hostPart.slice(2);
    if (
      !suffix ||
      suffix.includes('*') ||
      suffix.startsWith('.') ||
      suffix.endsWith('.')
    ) {
      return false;
    }
    try {
      const parsed = new URL(`https://${suffix}`);
      const hostname = parsed.hostname;
      if (
        !hostname ||
        hostname.endsWith('.') ||
        !hostname.includes('.') ||
        parsed.username !== '' ||
        parsed.password !== '' ||
        parsed.pathname !== '/' ||
        parsed.search !== '' ||
        parsed.hash !== ''
      ) {
        return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  if (hostPart.includes('*')) {
    return false;
  }

  return isValidHostWithOptionalPort(hostPart);
}

function isValidHostWithOptionalPort(value: string): boolean {
  try {
    const parsed = new URL(`https://${value}`);
    return (
      Boolean(parsed.hostname) &&
      parsed.username === '' &&
      parsed.password === '' &&
      parsed.pathname === '/' &&
      parsed.search === '' &&
      parsed.hash === ''
    );
  } catch {
    return false;
  }
}

const SecretRecordSchema = z
  .record(z.string(), z.string().min(32))
  .superRefine((record, ctx) => {
    const keys = Object.keys(record);
    if (keys.length === 0) {
      ctx.addIssue({
        code: 'custom',
        message: 'At least one secret entry is required.',
      });
      return;
    }

    for (const key of keys) {
      if (
        !POSITIVE_INTEGER_KEY_REGEX.test(key) ||
        !Number.isSafeInteger(Number(key))
      ) {
        ctx.addIssue({
          code: 'custom',
          path: [key],
          message: 'Secret identifiers must be positive safe integer strings.',
        });
      }
    }
  });

const AuthorizationParamValueSchema = z.union([
  z.string(),
  z.number(),
  z.boolean(),
]);

type CookieValidationOptions = {
  domain?: string;
  path?: string;
  secure?: boolean;
  sameSite?: 'lax' | 'strict' | 'none';
  httpOnly?: boolean;
};

function validateCookieConfig(
  name: string,
  cookie: CookieValidationOptions,
  context: z.RefinementCtx,
  sampleNameSuffix: string,
) {
  if (!COOKIE_TOKEN_REGEX.test(name)) {
    context.addIssue({
      code: 'custom',
      path: ['name'],
      message:
        'Cookie name must contain only valid RFC 6265 cookie-name token characters.',
    });
  }

  if (cookie.domain !== undefined && !COOKIE_DOMAIN_REGEX.test(cookie.domain)) {
    context.addIssue({
      code: 'custom',
      path: ['cookie', 'domain'],
      message: 'Cookie domain must be a valid domain name.',
    });
  }

  const lowerName = name.toLowerCase();
  const isHostPrefix = lowerName.startsWith(HOST_COOKIE_PREFIX.toLowerCase());
  const isSecurePrefix = lowerName.startsWith(
    SECURE_COOKIE_PREFIX.toLowerCase(),
  );

  if (isHostPrefix) {
    if (cookie.domain !== undefined) {
      context.addIssue({
        code: 'custom',
        path: ['cookie', 'domain'],
        message: `${HOST_COOKIE_PREFIX} cookies must not set a domain.`,
      });
    }

    if (cookie.path !== '/') {
      context.addIssue({
        code: 'custom',
        path: ['cookie', 'path'],
        message: `${HOST_COOKIE_PREFIX} cookies must use path "/".`,
      });
    }
  }

  if (isHostPrefix || isSecurePrefix) {
    if (cookie.secure !== true) {
      context.addIssue({
        code: 'custom',
        path: ['cookie', 'secure'],
        message: `${HOST_COOKIE_PREFIX} and ${SECURE_COOKIE_PREFIX} cookies must be secure.`,
      });
    }
  }

  if (cookie.sameSite === 'none' && cookie.secure !== true) {
    context.addIssue({
      code: 'custom',
      path: ['cookie', 'secure'],
      message: 'Cookies with sameSite "none" must set secure to true.',
    });
  }

  if (
    COOKIE_TOKEN_REGEX.test(name) &&
    (cookie.domain === undefined || COOKIE_DOMAIN_REGEX.test(cookie.domain))
  ) {
    const sampleCookieName = `${name}${sampleNameSuffix}`;
    let overhead: number;
    try {
      overhead = serialize(sampleCookieName, '', {
        domain: cookie.domain,
        path: cookie.path ?? '/',
        secure: cookie.secure,
        sameSite: cookie.sameSite,
        httpOnly: true,
        maxAge: MAX_SESSION_ABSOLUTE_DURATION,
      }).length;
    } catch {
      context.addIssue({
        code: 'custom',
        path: ['cookie'],
        message: 'Cookie attributes could not be serialized.',
      });
      return;
    }

    if (COOKIE_LIMIT_BYTES - overhead - 2 < MIN_COOKIE_VALUE_ROOM_BYTES) {
      context.addIssue({
        code: 'custom',
        path: ['cookie'],
        message:
          'Cookie name and attributes leave too little room for sealed cookie values.',
      });
    }
  }
}

const SessionSchema = z
  .object({
    name: z
      .string()
      .min(1)
      .max(
        64,
        'Session cookie name must be at most 64 characters to fit within overlay cookie budgets.',
      )
      .optional()
      .default('__Host-Mondo')
      .describe('Cookie name prefix used for the session cookie set.'),
    idleDuration: z
      .union([z.number().int().positive(), z.literal(false)])
      .default(DEFAULT_SESSION_IDLE_DURATION)
      .describe(
        'Idle session duration in seconds. Set to false to disable activity-based session extension.',
      ),
    absoluteDuration: z
      .number()
      .int()
      .positive()
      .max(MAX_SESSION_ABSOLUTE_DURATION)
      .default(DEFAULT_SESSION_ABSOLUTE_DURATION)
      .describe(
        'Bounded maximum session lifetime in seconds from login (defaults to 7 days).',
      ),
    cookie: z
      .object({
        domain: z
          .string()
          .optional()
          .describe('Optional domain shared by session cookies.'),
        path: RelativePathSchema.optional()
          .default('/')
          .describe('Path scope for session cookies.'),
        httpOnly: z
          .literal(true)
          .optional()
          .default(true)
          .describe('Always true for server-managed authentication cookies.'),
        sameSite: z
          .enum(['lax', 'strict', 'none'])
          .optional()
          .default('lax')
          .describe('SameSite policy used for session cookies.'),
        secure: z
          .boolean()
          .default(true)
          .describe('Whether session cookies require HTTPS.'),
      })
      .describe('Cookie options for the tamper-proof iron-session cookies.'),
  })
  .superRefine((session, context) => {
    validateCookieConfig(
      session.name,
      session.cookie,
      context,
      '.Authentication.9',
    );
  })
  .describe('Application session storage and expiration settings.');

const Schema = z
  .object({
    authorization: z
      .object({
        response_type: z
          .enum(['code'])
          .default('code')
          .describe(
            'OAuth response type. This SDK uses authorization code flow.',
          ),
        scope: z
          .string()
          .default('openid profile email')
          .describe('Default scopes requested during login.'),
        response_mode: z
          .enum(['query', 'form_post'])
          .default('query')
          .describe(
            'How the authorization response is returned to the callback.',
          ),
        audience: z
          .string()
          .optional()
          .describe('Optional API audience for access token issuance.'),
        display: z
          .enum(['page', 'popup', 'touch', 'wap'])
          .optional()
          .describe(
            'OIDC display preference forwarded to the authorization URL.',
          ),
        prompt: z
          .enum(['none', 'login', 'consent', 'select_account'])
          .optional()
          .describe('OIDC prompt behavior forwarded to the authorization URL.'),
        max_age: z
          .number()
          .int()
          .nonnegative()
          .optional()
          .describe(
            'Maximum authentication age, in seconds (0 forces re-authentication).',
          ),
        ui_locales: z
          .string()
          .optional()
          .describe('Preferred UI locales sent to the identity provider.'),
        id_token_hint: z
          .string()
          .optional()
          .describe('Optional ID token hint sent to the identity provider.'),
        login_hint: z
          .string()
          .optional()
          .describe('Optional login hint sent to the identity provider.'),
        acr_values: z
          .string()
          .optional()
          .describe('Optional authentication context values.'),
      })
      .catchall(AuthorizationParamValueSchema)
      .describe(
        'Authorization URL parameters. Unknown string, number, and boolean values are preserved for provider-specific options.',
      ),
    baseURL: BaseUrlSchema.describe(
      'Public application origin used to construct default redirect URLs.',
    ),
    trustedHosts: z
      .array(TrustedHostSchema)
      .optional()
      .default([])
      .describe(
        'Additional trusted hosts, wildcard hosts (e.g. "*.previews.example.com"), or origins allowed for multi-host and preview deployments.',
      ),
    clientId: z
      .string()
      .min(1)
      .describe('OIDC client identifier for this application.'),
    clientSecret: z
      .string()
      .min(1)
      .describe('OIDC client secret used for token endpoint authentication.'),
    issuerBaseURL: HttpsOrLoopbackUrlSchema.describe(
      'Issuer origin used for OIDC discovery and logout redirects.',
    ),
    secret: z
      .union([
        z.string().min(32),
        z.array(z.string().min(32)).min(1),
        SecretRecordSchema,
      ])
      .describe(
        'Secret, rotated secret array, or stable keyed secret map used by iron-session to seal transaction and session cookies.',
      ),
    session: SessionSchema,
    routes: z
      .object({
        login: RelativePathSchema.default('/auth/login').describe(
          'Route that starts the login transaction.',
        ),
        callback: RelativePathSchema.default('/auth/callback').describe(
          'Route that completes the authorization code exchange.',
        ),
        logout: RelativePathSchema.default('/auth/logout').describe(
          'Route that clears the application session.',
        ),
        session: RelativePathSchema.default('/auth/session').describe(
          'Route that returns the current session as JSON.',
        ),
        accessToken: z
          .union([RelativePathSchema, z.literal(false)])
          .default('/auth/access-token')
          .describe(
            'Route that returns or refreshes the current access token. Set to false in server-only apps to disable browser token delivery.',
          ),
        authorizationError: RelativePathSchema.optional().describe(
          'Optional application route shown after a verified authorization error, such as denied consent.',
        ),
        loginError: RelativePathSchema.optional().describe(
          'Optional application route shown after the login route fails before redirecting to the identity provider.',
        ),
        callbackError: RelativePathSchema.optional().describe(
          'Optional application route shown after the callback route fails outside a verified provider authorization error.',
        ),
        postLogoutRedirect: RelativePathSchema.default('/').describe(
          'Application path to redirect to after logout.',
        ),
      })
      .superRefine((routes, ctx) => {
        const builtInRoutes: Array<
          [
            'login' | 'callback' | 'logout' | 'session' | 'accessToken',
            string | false,
          ]
        > = [
          ['login', routes.login],
          ['callback', routes.callback],
          ['logout', routes.logout],
          ['session', routes.session],
          ['accessToken', routes.accessToken],
        ];
        const seenBuiltIn = new Map<string, string>();
        for (const [routeName, routePath] of builtInRoutes) {
          if (typeof routePath !== 'string') continue;
          if (seenBuiltIn.has(routePath)) {
            ctx.addIssue({
              code: 'custom',
              message: `Must not collide with routes.${seenBuiltIn.get(routePath)}.`,
              path: [routeName],
            });
          } else {
            seenBuiltIn.set(routePath, routeName);
          }
        }

        const authRoutes = new Set(seenBuiltIn.keys());

        for (const routeName of [
          'authorizationError',
          'loginError',
          'callbackError',
        ] as const) {
          const route = routes[routeName];
          if (route && authRoutes.has(route)) {
            ctx.addIssue({
              code: 'custom',
              message: 'Must not match a built-in auth route.',
              path: [routeName],
            });
          }
        }
      })
      .describe('Application routes mounted by the auth client.'),
    transaction: z
      .object({
        name: z
          .string()
          .min(1)
          .default('__Host-Mondo.Verification')
          .describe(
            'Cookie name used to store login transaction verification.',
          ),
        ttl: z
          .number()
          .int()
          .positive()
          .max(MAX_TRANSACTION_TTL)
          .default(DEFAULT_TRANSACTION_TTL)
          .describe(
            'Lifetime of a login transaction in seconds (defaults to 600s / 10 minutes, max 3600s).',
          ),
        cookie: z
          .object({
            domain: z
              .string()
              .optional()
              .describe('Optional domain shared by transaction cookies.'),
            httpOnly: z
              .literal(true)
              .optional()
              .default(true)
              .describe('Always true for transaction cookies.'),
            secure: z
              .boolean()
              .optional()
              .default(true)
              .describe('Whether transaction cookies require HTTPS.'),
            sameSite: z
              .enum(['lax', 'strict', 'none'])
              .default('lax')
              .describe('SameSite policy used for transaction cookies.'),
            path: RelativePathSchema.optional()
              .default('/')
              .describe('Path scope for transaction cookies.'),
          })
          .describe('Cookie options for temporary login transaction state.'),
      })
      .superRefine((transaction, context) => {
        validateCookieConfig(
          transaction.name,
          transaction.cookie,
          context,
          '.0',
        );
      })
      .describe('Short-lived state used to verify authorization callbacks.'),
  })
  .superRefine((config, ctx) => {
    const sessionPrefix = config.session.name;
    const sessionReserved = new Set<string>([
      `${sessionPrefix}.Session`,
      `${sessionPrefix}.Authorization`,
      `${sessionPrefix}.Authentication`,
      `${sessionPrefix}.Touch`,
      `${sessionPrefix}.Refresh`,
      `${sessionPrefix}.Touch.0`,
      `${sessionPrefix}.Touch.1`,
      `${sessionPrefix}.Refresh.0`,
      `${sessionPrefix}.Refresh.1`,
    ]);
    for (const part of ['Session', 'Authorization', 'Authentication']) {
      for (let index = 0; index < 10; index++) {
        sessionReserved.add(`${sessionPrefix}.${part}.${index}`);
      }
    }
    if (sessionReserved.has(config.transaction.name)) {
      ctx.addIssue({
        code: 'custom',
        path: ['transaction', 'name'],
        message:
          'Transaction cookie name must not collide with session cookies.',
      });
    }
  })
  .describe('Validated configuration for @go-mondo/auth-js.');

export default Schema;
