import type { Config } from '../config/types';

/**
 * Cache-Control header applied to sensitive auth routes and token/session
 * responses so neither shared caches nor browsers persist sensitive payloads.
 */
export const NO_STORE_CACHE_CONTROL = 'private, no-store';

/**
 * Returns whether `value` contains any ASCII control characters (`< 0x20` or `0x7f`).
 */
export function hasControlCharacters(value: string): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Returns whether a parsed URL hostname is an explicit loopback address
 * allowed for local HTTP development.
 */
export function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.toLowerCase();
  return (
    normalized === 'localhost' ||
    normalized === '127.0.0.1' ||
    normalized === '[::1]' ||
    normalized === '::1'
  );
}

/**
 * Returns whether `url` uses HTTPS, or HTTP exclusively on a parsed loopback
 * host, and carries no embedded userinfo credentials.
 */
export function isHttpsOrLoopbackUrl(url: URL): boolean {
  if (url.username !== '' || url.password !== '') {
    return false;
  }

  if (url.protocol === 'https:') {
    return true;
  }

  return url.protocol === 'http:' && isLoopbackHost(url.hostname);
}

/**
 * Returns a same-origin redirect target or `undefined`.
 *
 * @param dangerousRedirect - Untrusted path or URL from a request.
 * @param safeBaseUrl - Origin that redirects must stay within.
 */
export function toSafeRedirect(
  dangerousRedirect: string,
  safeBaseUrl: URL,
): string | undefined {
  if (
    !dangerousRedirect ||
    hasControlCharacters(dangerousRedirect) ||
    dangerousRedirect.startsWith('//') ||
    dangerousRedirect.startsWith('/\\') ||
    dangerousRedirect.startsWith('\\')
  ) {
    return undefined;
  }

  let url: URL;
  try {
    url = new URL(dangerousRedirect, safeBaseUrl);
  } catch (_e) {
    return undefined;
  }

  if (
    url.protocol === safeBaseUrl.protocol &&
    (url.protocol === 'https:' || url.protocol === 'http:') &&
    url.username === '' &&
    url.password === '' &&
    url.origin === safeBaseUrl.origin
  ) {
    return url.toString();
  }

  return undefined;
}

/**
 * Validates that a parsed origin is either the configured `baseURL` origin or
 * explicitly allowed by `config.trustedHosts`.
 */
export function isTrustedOrigin(
  config: Config,
  candidateOrigin: string,
): boolean {
  let candidate: URL;
  try {
    candidate = new URL(candidateOrigin);
  } catch {
    return false;
  }

  if (candidate.origin === 'null' || !isHttpsOrLoopbackUrl(candidate)) {
    return false;
  }

  const base = new URL(config.baseURL);
  if (candidate.origin === base.origin) {
    return true;
  }

  const trustedHosts = config.trustedHosts ?? [];
  return trustedHosts.some((entry) => matchesTrustedHost(candidate, entry));
}

/**
 * Resolves the public request origin only when it matches `config.baseURL` or
 * `config.trustedHosts`. Returns `undefined` when the request host is untrusted.
 */
export function resolveTrustedRequestOrigin(
  config: Config,
  requestUrl: string | URL,
): string | undefined {
  let parsed: URL;
  try {
    parsed = requestUrl instanceof URL ? requestUrl : new URL(requestUrl);
  } catch {
    return undefined;
  }

  return isTrustedOrigin(config, parsed.origin) ? parsed.origin : undefined;
}

/**
 * Verifies that a state-changing request (`POST`) originated from a trusted
 * application origin rather than a cross-site or untrusted same-site page.
 */
export function verifySameOriginRequest(config: Config, req: Request): boolean {
  const targetOrigin = resolveTrustedRequestOrigin(config, req.url);
  if (!targetOrigin) {
    return false;
  }

  const site = req.headers.get('sec-fetch-site')?.toLowerCase() ?? null;
  const origin = req.headers.get('origin');
  const referer = req.headers.get('referer');

  if (site !== null) {
    if (site === 'cross-site') {
      return false;
    }

    if (site === 'same-origin') {
      // A page with `Referrer-Policy: no-referrer` sends `Origin: null` alongside
      // `Sec-Fetch-Site: same-origin`; accept only when Origin is absent, null, or
      // matches the trusted target origin.
      if (origin !== null && origin !== 'null' && origin !== targetOrigin) {
        return false;
      }
      return true;
    }

    if (site === 'same-site') {
      // Require an explicit trusted Origin for sibling-subdomain same-site posts
      // (e.g. app.example.com posting to auth.example.com).
      return origin !== null && isTrustedOrigin(config, origin);
    }

    // `sec-fetch-site: none` is a user-initiated navigation, not a same-origin POST.
    return false;
  }

  if (origin !== null) {
    return origin !== 'null' && isTrustedOrigin(config, origin);
  }

  if (referer !== null) {
    try {
      const refererOrigin = new URL(referer).origin;
      return isTrustedOrigin(config, refererOrigin);
    } catch {
      return false;
    }
  }

  // Non-browser clients (no Fetch Metadata, Origin, or Referer) are allowed when
  // targeting a validated trusted host.
  return true;
}

/**
 * Verifies that a sensitive `GET` request (such as `/auth/session` or
 * `/auth/access-token`) originated from the same trusted origin (or an
 * explicitly trusted sibling origin) rather than a cross-site page.
 */
export function verifySameOriginGetRequest(
  config: Config,
  req: Request,
): boolean {
  const targetOrigin = resolveTrustedRequestOrigin(config, req.url);
  if (!targetOrigin) {
    return false;
  }

  const site = req.headers.get('sec-fetch-site')?.toLowerCase() ?? null;
  const origin = req.headers.get('origin');
  const referer = req.headers.get('referer');

  if (site !== null) {
    if (site === 'same-origin') {
      return origin === null || origin === 'null' || origin === targetOrigin;
    }

    if (site === 'same-site') {
      return origin !== null && isTrustedOrigin(config, origin);
    }

    if (site === 'none') {
      return origin === null;
    }

    return false;
  }

  if (origin !== null) {
    return origin !== 'null' && isTrustedOrigin(config, origin);
  }

  if (referer !== null) {
    try {
      const refererOrigin = new URL(referer).origin;
      return isTrustedOrigin(config, refererOrigin);
    } catch {
      return false;
    }
  }

  return true;
}

function matchesTrustedHost(candidate: URL, entry: string): boolean {
  const normalized = entry.trim().toLowerCase();
  if (!normalized) {
    return false;
  }

  // Exact or wildcard origin with explicit scheme, e.g. `https://*.previews.example.com`
  if (normalized.includes('://')) {
    const schemeEnd = normalized.indexOf('://');
    const scheme = normalized.slice(0, schemeEnd + 1);
    const hostPattern = normalized.slice(schemeEnd + 3);
    if (candidate.protocol !== scheme) {
      return false;
    }
    return matchesHostPattern(candidate, hostPattern);
  }

  // Host-only entries require HTTPS unless loopback.
  return matchesHostPattern(candidate, normalized);
}

function matchesHostPattern(candidate: URL, pattern: string): boolean {
  if (!pattern || pattern.includes('@') || pattern.includes('\\')) {
    return false;
  }

  const wildcard = pattern.startsWith('*.');
  const rawHost = wildcard ? pattern.slice(2) : pattern;
  if (
    !rawHost ||
    (wildcard && (rawHost.startsWith('.') || rawHost.endsWith('.')))
  ) {
    return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(`${candidate.protocol}//${rawHost}`);
  } catch {
    return false;
  }

  if (
    !parsed.hostname ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.pathname !== '/' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    return false;
  }

  // URL.port omits the scheme's default, including an explicitly supplied one.
  const defaultPort = candidate.protocol === 'https:' ? '443' : '80';
  if ((parsed.port || defaultPort) !== (candidate.port || defaultPort)) {
    return false;
  }

  const hostname = parsed.hostname.toLowerCase();
  const host = candidate.hostname.toLowerCase();
  return wildcard
    ? host.length > hostname.length + 1 && host.endsWith(`.${hostname}`)
    : host === hostname;
}

/**
 * Builds the redirect URI sent to the identity provider.
 *
 * @param config - Validated auth configuration.
 * @param origin - Optional trusted request origin used for preview deployments
 * and multi-host apps.
 */
export function getAuthorizationRedirectURL(
  config: Config,
  origin?: string,
): URL {
  return pathOrURLToURL(config, config.routes.callback, origin);
}

/**
 * Converts either an absolute URL or application path into a URL object.
 *
 * Relative paths resolve against the trusted request origin when provided,
 * otherwise against the configured base URL.
 */
export function pathOrURLToURL(
  config: Config,
  pathOrUrl: string | URL,
  origin?: string,
): URL {
  if (pathOrUrl instanceof URL) {
    return pathOrUrl;
  }

  try {
    return new URL(pathOrUrl);
  } catch (_) {
    return new URL(joinURL(origin || config.baseURL, pathOrUrl));
  }
}

function joinURL(base: string, path: string): string {
  return `${base.replace(/\/+$/, '')}/${path.replace(/^\/+/, '')}`;
}

/**
 * A mutable redirect response with explicit `private, no-store` caching so
 * adapters can attach session cookies safely.
 */
export function redirect(url: string | URL, status: 303 | 307 = 303): Response {
  return new Response(null, {
    status,
    headers: {
      location: new URL(url).href,
      'cache-control': NO_STORE_CACHE_CONTROL,
    },
  });
}
