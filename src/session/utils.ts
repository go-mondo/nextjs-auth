export const epoch = (): number => Math.floor(Date.now() / 1000);

/**
 * Fallback access-token lifetime in seconds when an identity provider omits
 * `expires_in`. Kept short and consistent across login, refresh, and resource
 * grants.
 */
export const DEFAULT_ACCESS_TOKEN_LIFETIME = 300;

const NUMERIC_STRING_REGEX = /^-?\d+(?:\.\d+)?$/;

const PROTOTYPE_POLLUTION_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

/**
 * Resolves a token's absolute expiration timestamp (epoch seconds) from an
 * OAuth `expires_in` value using consistent fail-closed rules:
 *
 * - Missing (`undefined` / `null`): defaults to `now + DEFAULT_ACCESS_TOKEN_LIFETIME`.
 * - Finite positive number (or numeric string): `now + Math.floor(value)`.
 * - Zero or negative finite number: `now` (immediately expired).
 * - Invalid (`NaN`, `Infinity`, non-numeric string, boolean, object): `0` (immediately expired).
 */
export function resolveTokenExpiresAt(
  expiresIn: unknown,
  now = epoch(),
): number {
  if (expiresIn === undefined || expiresIn === null) {
    return now + DEFAULT_ACCESS_TOKEN_LIFETIME;
  }

  let parsed: number;
  if (typeof expiresIn === 'number') {
    parsed = expiresIn;
  } else if (
    typeof expiresIn === 'string' &&
    NUMERIC_STRING_REGEX.test(expiresIn.trim())
  ) {
    parsed = Number(expiresIn.trim());
  } else {
    return 0;
  }

  if (!Number.isFinite(parsed)) {
    return 0;
  }

  if (parsed <= 0) {
    return now;
  }

  return now + Math.floor(parsed);
}

/**
 * Returns whether an access token expiration timestamp is expired or invalid.
 * Non-finite values always fail closed as expired.
 */
export function isTokenExpired(
  expiresAt: unknown,
  skewSeconds = 60,
  now = epoch(),
): boolean {
  if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt)) {
    return true;
  }

  const effectiveSkew =
    typeof skewSeconds === 'number' && Number.isFinite(skewSeconds)
      ? Math.max(0, skewSeconds)
      : 60;

  return expiresAt <= now + effectiveSkew;
}

/**
 * Copies own enumerable properties into a clean plain object, stripping
 * prototype-pollution keys and any caller-specified reserved keys.
 */
export function sanitizeRecord(
  input: Record<string, unknown>,
  reservedKeys?: ReadonlySet<string>,
): Record<string, unknown> {
  const clean: Record<string, unknown> = {};

  for (const [key, value] of Object.entries(input)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(key) || reservedKeys?.has(key)) {
      continue;
    }
    clean[key] = value;
  }

  return clean;
}
