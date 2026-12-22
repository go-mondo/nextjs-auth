import type { MondoInstance } from '../core/instance';
import { AccessTokenError, AccessTokenErrorCode } from '../errors/access-token';
import { ConfigError } from '../errors/config';
import {
  isLoopbackHost,
  NO_STORE_CACHE_CONTROL,
  verifySameOriginGetRequest,
  verifySameOriginRequest,
} from '../http/url';
import {
  type AccessTokenResult,
  type GetAccessTokenOptions,
  getAccessTokenFactory,
} from '../oauth/access-token';
import type { Claims } from '../session/types';

/** Maximum JSON body size accepted by POST `/auth/access-token`. */
const MAX_ACCESS_TOKEN_BODY_BYTES = 16 * 1024;

/** Maximum refresh skew (24h) accepted from browser requests. */
const MAX_REFRESH_BEFORE_EXPIRES_IN = 24 * 60 * 60;

/** Maximum number of scopes accepted in a single request. */
const MAX_SCOPE_COUNT = 100;

/** Maximum total length of a scope string in a single request. */
const MAX_SCOPE_LENGTH = 4096;

/** RFC 6749 §3.3 scope-token characters. */
const SCOPE_TOKEN_REGEX = /^[\x21\x23-\x5b\x5d-\x7e]+$/;

export interface AccessTokenOptions extends GetAccessTokenOptions {
  /**
   * Optional allowlist of RFC 8707 resources that browser requests may ask for.
   *
   * When set, every request must resolve to a resource in this list (either via
   * static `resource` or in the `POST` body). When omitted and `resource` is
   * set, browser requests cannot override `resource` to a different value.
   */
  allowedResources?: Array<string>;

  /**
   * Optional allowlist of OAuth scopes permitted on tokens returned by this
   * route.
   *
   * When set, every scope requested by the browser and every granted scope on
   * the returned token must be in this list. For default requests without
   * explicit `scopes`, either include your login scopes in `allowedScopes` or
   * set static `scopes` so the route downscopes via refresh. When omitted and
   * `scopes` is set, browser requests cannot widen beyond `scopes`.
   */
  allowedScopes?: Array<string>;

  /**
   * Optional projection applied before the route returns JSON.
   *
   * Empty projections (`undefined`, `null`, `false`, `""`, or `{}`) fail closed
   * with 403 instead of falling back to the raw token.
   */
  transform?: (token: AccessTokenResult) => unknown;
}

type AccessTokenRequestOptions = Pick<
  GetAccessTokenOptions,
  'refresh' | 'refreshBeforeExpiresIn' | 'resource' | 'scopes'
>;

/**
 * Builds a route handler for the configured access-token route.
 */
export type AccessTokenHandler = (
  options?: AccessTokenOptions,
) => (req: Request) => Promise<Response>;

/**
 * Creates an access-token handler bound to one auth client instance.
 *
 * The returned handler exposes the same refresh behavior as
 * `auth.getAccessToken()`, enforces same-origin CSRF checks and strict JSON
 * validation on `POST`, enforces application scope/resource policy, and maps
 * stable access-token error codes to sanitized HTTP responses.
 *
 * @param instance - Validated auth client instance.
 */
export const accessTokenHandlerFactory =
  <UserClaims extends Claims>(instance: MondoInstance): AccessTokenHandler =>
  (options?: AccessTokenOptions) => {
    assertStaticResource(options?.resource, 'resource');
    assertStaticAllowedResources(options?.allowedResources);
    assertStaticScopes(options?.scopes, 'scopes');
    assertStaticScopes(options?.allowedScopes, 'allowedScopes');

    const { allowedResources, allowedScopes, transform, ...staticOptions } =
      options ?? {};

    const allowedResourceSet = allowedResources
      ? new Set(allowedResources)
      : undefined;
    if (
      allowedResourceSet &&
      staticOptions.resource !== undefined &&
      !allowedResourceSet.has(staticOptions.resource)
    ) {
      throw new ConfigError([
        {
          path: ['resource'],
          message: 'Configured resource must be included in allowedResources.',
        },
      ]);
    }

    const staticScopeList = parseScopeList(staticOptions.scopes);
    const explicitAllowedScopeSet = allowedScopes
      ? new Set(parseScopeList(allowedScopes))
      : undefined;
    if (
      explicitAllowedScopeSet &&
      staticScopeList.some((scope) => !explicitAllowedScopeSet.has(scope))
    ) {
      throw new ConfigError([
        {
          path: ['scopes'],
          message: 'Configured scopes must be included in allowedScopes.',
        },
      ]);
    }
    const permittedScopeSet =
      explicitAllowedScopeSet ??
      (staticScopeList.length > 0 ? new Set(staticScopeList) : undefined);

    return async (req: Request): Promise<Response> => {
      if (req.method !== 'GET' && req.method !== 'POST') {
        return new Response(null, {
          status: 405,
          headers: {
            allow: 'GET, POST',
            'cache-control': NO_STORE_CACHE_CONTROL,
          },
        });
      }

      if (
        (req.method === 'POST' &&
          !verifySameOriginRequest(instance.config, req)) ||
        (req.method === 'GET' &&
          !verifySameOriginGetRequest(instance.config, req))
      ) {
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

      try {
        const requestOptions = await getRequestOptions(req);
        const resolvedOptions = enforcePolicy(
          staticOptions,
          requestOptions,
          allowedResourceSet,
          permittedScopeSet,
        );

        const getAccessToken = getAccessTokenFactory<UserClaims>(instance);
        let token = await getAccessToken(resolvedOptions);

        if (explicitAllowedScopeSet) {
          const resolveEffectiveScopes = (scope: string | undefined) => {
            const parsed = parseScopeList(scope);
            if (parsed.length > 0) {
              return parsed;
            }
            // RFC 6749 §5.1 allows the IdP to omit `scope` when the granted
            // scope matches what was requested.
            return parseScopeList(
              resolvedOptions.scopes ?? instance.config.authorization.scope,
            );
          };

          let effectiveScopes = resolveEffectiveScopes(token.scope);
          let hasDisallowed = effectiveScopes.some(
            (scope) => !explicitAllowedScopeSet.has(scope),
          );
          if (
            hasDisallowed &&
            resolvedOptions.scopes !== undefined &&
            resolvedOptions.refresh !== true
          ) {
            token = await getAccessToken({
              ...resolvedOptions,
              refresh: true,
            });
            effectiveScopes = resolveEffectiveScopes(token.scope);
            hasDisallowed = effectiveScopes.some(
              (scope) => !explicitAllowedScopeSet.has(scope),
            );
          }
          if (hasDisallowed || effectiveScopes.length === 0) {
            throw new AccessTokenError(
              AccessTokenErrorCode.INSUFFICIENT_SCOPE,
              'The access token includes scopes not permitted by this application.',
            );
          }
        }

        if (transform) {
          const projected = transform(token);
          if (isEmptyProjection(projected)) {
            return Response.json(
              {
                error: 'ERR_FORBIDDEN',
                error_description: 'Access token response is not permitted.',
              },
              {
                status: 403,
                headers: { 'cache-control': NO_STORE_CACHE_CONTROL },
              },
            );
          }

          return Response.json(projected, {
            headers: { 'cache-control': NO_STORE_CACHE_CONTROL },
          });
        }

        return Response.json(token, {
          headers: { 'cache-control': NO_STORE_CACHE_CONTROL },
        });
      } catch (error) {
        if (error instanceof AccessTokenError) {
          return Response.json(
            {
              error: error.code,
              error_description: error.publicMessage,
            },
            {
              status: getStatusCode(error.code as AccessTokenErrorCode),
              headers: { 'cache-control': NO_STORE_CACHE_CONTROL },
            },
          );
        }

        throw error;
      }
    };
  };

function enforcePolicy(
  staticOptions: GetAccessTokenOptions,
  requestOptions: AccessTokenRequestOptions | undefined,
  allowedResourceSet: ReadonlySet<string> | undefined,
  permittedScopeSet: ReadonlySet<string> | undefined,
): GetAccessTokenOptions {
  const merged: GetAccessTokenOptions = {
    ...staticOptions,
    ...(requestOptions ?? {}),
  };

  // Prevent browser requests from weakening server-enforced freshness options.
  if (staticOptions.refresh === true) {
    merged.refresh = true;
  }
  if (
    staticOptions.refreshBeforeExpiresIn !== undefined &&
    requestOptions?.refreshBeforeExpiresIn !== undefined
  ) {
    merged.refreshBeforeExpiresIn = Math.max(
      staticOptions.refreshBeforeExpiresIn,
      requestOptions.refreshBeforeExpiresIn,
    );
  }

  // Enforce resource policy independently of request defaults.
  if (allowedResourceSet) {
    if (
      requestOptions?.resource !== undefined &&
      !allowedResourceSet.has(requestOptions.resource)
    ) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_TARGET,
        'The requested resource is not permitted by this application.',
      );
    }
    if (merged.resource === undefined) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_TARGET,
        'A permitted resource must be specified.',
      );
    }
    if (!allowedResourceSet.has(merged.resource)) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_TARGET,
        'The requested resource is not permitted by this application.',
      );
    }
  } else if (
    staticOptions.resource !== undefined &&
    requestOptions?.resource !== undefined &&
    requestOptions.resource !== staticOptions.resource
  ) {
    throw new AccessTokenError(
      AccessTokenErrorCode.INVALID_TARGET,
      'The requested resource is not permitted by this application.',
    );
  }

  // Enforce scope policy independently of request defaults.
  if (permittedScopeSet) {
    for (const candidateScopes of [requestOptions?.scopes, merged.scopes]) {
      if (candidateScopes === undefined) continue;
      const requestedScopes = parseScopeList(candidateScopes);
      const disallowed = requestedScopes.some(
        (scope) => !permittedScopeSet.has(scope),
      );
      if (disallowed) {
        throw new AccessTokenError(
          AccessTokenErrorCode.INSUFFICIENT_SCOPE,
          'One or more requested scopes are not permitted by this application.',
        );
      }
    }
  }

  return merged;
}

async function getRequestOptions(
  req: Request,
): Promise<AccessTokenRequestOptions | undefined> {
  if (req.method !== 'POST') {
    return undefined;
  }

  const rawBody = await readBoundedText(req, MAX_ACCESS_TOKEN_BODY_BYTES);
  const contentType = req.headers.get('content-type')?.toLowerCase() ?? '';

  if (rawBody.trim().length === 0) {
    if (contentType && !isJsonContentType(contentType)) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_REQUEST,
        'Content-Type must be application/json.',
      );
    }
    return undefined;
  }

  if (!isJsonContentType(contentType)) {
    throw new AccessTokenError(
      AccessTokenErrorCode.INVALID_REQUEST,
      'Content-Type must be application/json.',
    );
  }

  let body: unknown;
  try {
    body = JSON.parse(rawBody);
  } catch {
    throw new AccessTokenError(
      AccessTokenErrorCode.INVALID_REQUEST,
      'Request body must be valid JSON.',
    );
  }

  if (!isPlainRecord(body)) {
    throw new AccessTokenError(
      AccessTokenErrorCode.INVALID_REQUEST,
      'Request body must be a JSON object.',
    );
  }

  const options: AccessTokenRequestOptions = {};

  if ('refresh' in body && body.refresh !== undefined) {
    if (typeof body.refresh !== 'boolean') {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_REQUEST,
        'The refresh option must be a boolean.',
      );
    }
    options.refresh = body.refresh;
  }

  if (
    'refreshBeforeExpiresIn' in body &&
    body.refreshBeforeExpiresIn !== undefined
  ) {
    if (
      typeof body.refreshBeforeExpiresIn !== 'number' ||
      !Number.isFinite(body.refreshBeforeExpiresIn) ||
      body.refreshBeforeExpiresIn < 0 ||
      body.refreshBeforeExpiresIn > MAX_REFRESH_BEFORE_EXPIRES_IN
    ) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_REQUEST,
        `The refreshBeforeExpiresIn option must be a finite number between 0 and ${MAX_REFRESH_BEFORE_EXPIRES_IN}.`,
      );
    }
    options.refreshBeforeExpiresIn = body.refreshBeforeExpiresIn;
  }

  if ('scopes' in body && body.scopes !== undefined) {
    const validatedScopes = validateScopes(body.scopes);
    if (validatedScopes.error) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_REQUEST,
        validatedScopes.error,
      );
    }
    options.scopes = validatedScopes.value;
  }

  if ('resource' in body && body.resource !== undefined) {
    const resource = getResourceError(body.resource);
    if (resource.error) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_REQUEST,
        resource.error,
      );
    }

    options.resource = resource.value;
  }

  return options;
}

async function readBoundedText(
  req: Request,
  maxBytes: number,
): Promise<string> {
  const declaredLength = req.headers.get('content-length');
  if (declaredLength !== null) {
    const parsedLength = Number(declaredLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      throw new AccessTokenError(
        AccessTokenErrorCode.INVALID_REQUEST,
        'Request body exceeds the maximum allowed size.',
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
        throw new AccessTokenError(
          AccessTokenErrorCode.INVALID_REQUEST,
          'Request body exceeds the maximum allowed size.',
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

function isJsonContentType(contentType: string): boolean {
  const mime = contentType.split(';', 1)[0]?.trim() ?? '';
  return mime === 'application/json';
}

function validateScopes(
  value: unknown,
):
  | { value: string | Array<string>; error?: undefined }
  | { value?: undefined; error: string } {
  let rawTokens: string[];

  if (typeof value === 'string') {
    if (value.length > MAX_SCOPE_LENGTH) {
      return { error: 'The scopes option exceeds the maximum allowed length.' };
    }
    if (hasControlCharacter(value) || /[^\x20-\x7e]/.test(value)) {
      return { error: 'The scopes option contains invalid scope characters.' };
    }
    rawTokens = value.trim().split(' ').filter(Boolean);
    if (rawTokens.length === 0) {
      return { error: 'The scopes option must not be empty.' };
    }
  } else if (Array.isArray(value)) {
    if (value.length === 0) {
      return { error: 'The scopes option must not be empty.' };
    }
    if (!value.every((scope): scope is string => typeof scope === 'string')) {
      return {
        error: 'The scopes option must be a string or array of strings.',
      };
    }
    const joined = value.join(' ');
    if (joined.length > MAX_SCOPE_LENGTH) {
      return { error: 'The scopes option exceeds the maximum allowed length.' };
    }
    if (hasControlCharacter(joined) || /[^\x20-\x7e]/.test(joined)) {
      return { error: 'The scopes option contains invalid scope characters.' };
    }
    rawTokens = value
      .flatMap((entry) => entry.trim().split(' '))
      .filter(Boolean);
    if (rawTokens.length === 0) {
      return { error: 'The scopes option must not be empty.' };
    }
  } else {
    return { error: 'The scopes option must be a string or array of strings.' };
  }

  if (rawTokens.length > MAX_SCOPE_COUNT) {
    return { error: 'Too many scopes requested.' };
  }

  if (!rawTokens.every((token) => SCOPE_TOKEN_REGEX.test(token))) {
    return { error: 'The scopes option contains invalid scope characters.' };
  }

  return { value: Array.isArray(value) ? rawTokens : rawTokens.join(' ') };
}

function parseScopeList(scopes: string | Array<string> | undefined): string[] {
  if (!scopes) return [];
  const raw = Array.isArray(scopes) ? scopes.join(' ') : scopes;
  return raw.trim().split(/\s+/).filter(Boolean);
}

/**
 * Validates an RFC 8707 resource indicator: an absolute `https:` URL (or
 * `http:` for parsed loopback hosts) without a fragment or credentials.
 */
function getResourceError(
  value: unknown,
): { value: string; error?: undefined } | { value?: undefined; error: string } {
  if (typeof value !== 'string') {
    return { error: 'The resource must be a string.' };
  }

  // URL parsing strips whitespace and tolerates a missing `//`, so check the
  // raw value that is sent to the token endpoint.
  if (/\s/.test(value) || hasControlCharacter(value)) {
    return {
      error: 'The resource must not contain whitespace or control characters.',
    };
  }

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return { error: 'The resource must be an absolute URL.' };
  }

  if (url.username !== '' || url.password !== '') {
    return { error: 'The resource must not contain embedded credentials.' };
  }

  if (
    !/^https?:\/\//i.test(value) ||
    (url.protocol !== 'https:' &&
      !(url.protocol === 'http:' && isLoopbackHost(url.hostname)))
  ) {
    return { error: 'The resource must be an https URL.' };
  }

  if (value.includes('#')) {
    return { error: 'The resource must not include a fragment.' };
  }

  return { value };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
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

function hasControlCharacter(value: string): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }

  return false;
}

function assertStaticResource(resource: string | undefined, pathKey: string) {
  if (resource === undefined) {
    return;
  }

  const { error } = getResourceError(resource);
  if (error) {
    throw new ConfigError([
      { message: error, path: ['accessTokenHandler', pathKey] },
    ]);
  }
}

function assertStaticAllowedResources(resources: Array<string> | undefined) {
  if (resources === undefined) {
    return;
  }

  if (resources.length === 0) {
    throw new ConfigError([
      {
        message: 'allowedResources must contain at least one resource.',
        path: ['accessTokenHandler', 'allowedResources'],
      },
    ]);
  }

  for (const resource of resources) {
    assertStaticResource(resource, 'allowedResources');
  }
}

function assertStaticScopes(
  scopes: string | Array<string> | undefined,
  pathKey: string,
) {
  if (scopes === undefined) {
    return;
  }

  const { error } = validateScopes(scopes);
  if (error) {
    throw new ConfigError([
      { message: error, path: ['accessTokenHandler', pathKey] },
    ]);
  }
}

function getStatusCode(code: AccessTokenErrorCode): number {
  switch (code) {
    case AccessTokenErrorCode.INVALID_REQUEST:
      return 400;
    case AccessTokenErrorCode.MISSING_SESSION:
    case AccessTokenErrorCode.MISSING_ACCESS_TOKEN:
    case AccessTokenErrorCode.MISSING_REFRESH_TOKEN:
    case AccessTokenErrorCode.EXPIRED_ACCESS_TOKEN:
    case AccessTokenErrorCode.INVALID_REFRESH_TOKEN:
      return 401;
    case AccessTokenErrorCode.INSUFFICIENT_SCOPE:
    case AccessTokenErrorCode.INVALID_TARGET:
      return 403;
    case AccessTokenErrorCode.FAILED_REFRESH_GRANT:
      return 502;
    case AccessTokenErrorCode.FAILED_SESSION_UPDATE:
      return 500;
  }
}
