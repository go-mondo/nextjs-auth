import { randomUUID } from '../crypto/hash';
import type { TokenEndpointResponse } from '../oauth/types';
import type {
  Claims,
  IdTokenClaims,
  SessionAuthentication,
  SessionAuthorization,
  SessionInterface,
  UserProfile,
} from './types';
import { epoch, resolveTokenExpiresAt, sanitizeRecord } from './utils';

const SESSION_BRAND = Symbol.for('@go-mondo/auth-js/Session');

const RESERVED_SESSION_PROPERTIES = new Set([
  'user',
  'issuedAt',
  'updatedAt',
  'expiresAt',
  'authorization',
  'authentication',
  'extensions',
  'sid',
]);

const RESERVED_ID_TOKEN_CLAIMS = new Set(['iat', 'exp', 'aud', 'iss', 'nonce']);

/**
 * Serializable session payload stored across sealed cookies.
 */
export type SerializedSession<UserClaims extends Claims = Claims> =
  SessionInterface<UserClaims> & {
    authentication?: SessionAuthentication;
    authorization?: SessionAuthorization;
    extensions?: Record<string, unknown>;
    /** Internal login identifier binding all sealed session cookie parts. */
    sid?: string;
  };

/**
 * Safe public representation of a session returned by the default session JSON
 * route. Never contains access, refresh, or ID tokens, or internal session IDs.
 */
export type PublicSession<UserClaims extends Claims = Claims> =
  SessionInterface<UserClaims>;

/**
 * Projects a full server session to the safe public fields approved for
 * browser JSON responses.
 */
export function toPublicSession<UserClaims extends Claims = Claims>(
  session: Session<UserClaims> | undefined,
): PublicSession<UserClaims> | undefined {
  if (!session) {
    return undefined;
  }

  return {
    user: session.user,
    issuedAt: session.issuedAt,
    updatedAt: session.updatedAt,
    expiresAt: session.expiresAt,
  };
}

/**
 * The user's session.
 *
 * The public session shape combines the base user claims cookie with optional
 * authentication and authorization cookies.
 *
 * @category Server
 */
export class Session<UserClaims extends Claims = Claims>
  implements SessionInterface<UserClaims>
{
  /**
   * The authenticated user (claims from the `id_token`)
   */
  user: UserProfile<UserClaims>;

  /**
   * A timestamp when authentication / session occurred
   */
  issuedAt: number;

  /**
   * A timestamp when authentication / session was last updated (touched)
   */
  updatedAt: number;

  /**
   * A timestamp when the authentication / session is set to expire
   */
  expiresAt: number;

  /**
   * OAuth access-token state stored separately from the base session payload.
   */
  authorization?: SessionAuthorization;

  /**
   * OIDC authentication token state stored separately from the base session
   * payload.
   */
  authentication?: SessionAuthentication;

  /**
   * Non-standard provider extension fields returned by the token endpoint,
   * isolated from validated claims and reserved session properties.
   */
  extensions?: Record<string, unknown>;

  /**
   * Internal identifier binding all sealed parts of this login session.
   */
  sid?: string;

  /**
   * Creates a normalized session object from sealed cookie payloads.
   */
  constructor(props: SerializedSession<UserClaims>) {
    this.user = props.user;
    this.issuedAt = props.issuedAt;
    this.updatedAt = props.updatedAt;
    this.expiresAt = props.expiresAt;
    this.authentication = props.authentication;
    this.authorization = props.authorization;
    if (props.extensions && Object.keys(props.extensions).length > 0) {
      this.extensions = props.extensions;
    }
    this.sid = props.sid;
    Object.defineProperty(this, SESSION_BRAND, {
      value: true,
      enumerable: false,
    });
  }

  static [Symbol.hasInstance](instance: unknown): boolean {
    if (typeof instance !== 'object' || instance === null) {
      return false;
    }
    // biome-ignore lint/complexity/noThisInStatic: respect user-defined Session subclasses
    if (Object.prototype.isPrototypeOf.call(this.prototype, instance)) {
      return true;
    }
    return (
      // biome-ignore lint/complexity/noThisInStatic: only match cross-bundle brand on Session itself, not subclasses
      this === Session &&
      (instance as Record<symbol, unknown>)[SESSION_BRAND] === true
    );
  }
}

/**
 * Converts an OIDC token endpoint response into the session model stored in
 * sealed cookies.
 *
 * Provider extension fields are isolated under `session.extensions` so they
 * cannot overwrite validated user claims or reserved session properties.
 *
 * @param tokenEndpointResponse - Token endpoint response returned by
 * `openid-client`.
 */
export function fromTokenEndpointResponse<UserClaims extends Claims = Claims>(
  tokenEndpointResponse: TokenEndpointResponse,
): Session<UserClaims> {
  if (typeof tokenEndpointResponse.id_token !== 'string') {
    throw new TypeError('Missing ID token in token endpoint response.');
  }

  const decoded = decodeJwt<IdTokenClaims>(tokenEndpointResponse.id_token);
  const now = epoch();
  const issuedAt =
    typeof decoded.iat === 'number' && Number.isFinite(decoded.iat)
      ? decoded.iat
      : now;
  const expiresAt =
    typeof decoded.exp === 'number' && Number.isFinite(decoded.exp)
      ? decoded.exp
      : now;

  const user = sanitizeRecord(
    decoded as Record<string, unknown>,
    RESERVED_ID_TOKEN_CLAIMS,
  ) as UserProfile<UserClaims>;

  const {
    id_token,
    access_token,
    scope,
    expires_in,
    expires_at: _expiresAt,
    refresh_token,
    token_type,
    ...remainder
  } = tokenEndpointResponse;

  const authorization: SessionAuthorization | undefined = access_token
    ? {
        accessToken: access_token,
        scope,
        expiresAt: resolveTokenExpiresAt(expires_in, now),
        refreshToken: refresh_token,
        type: token_type,
      }
    : undefined;

  const authentication: SessionAuthentication | undefined = id_token
    ? {
        idToken: id_token,
      }
    : undefined;

  const extensions = sanitizeRecord(remainder, RESERVED_SESSION_PROPERTIES);

  return new Session({
    user,
    issuedAt,
    updatedAt: issuedAt,
    expiresAt,
    authorization,
    authentication,
    extensions: Object.keys(extensions).length > 0 ? extensions : undefined,
    sid: randomUUID(),
  });
}

/**
 * Decodes the JSON payload of a JWT without verifying its signature.
 *
 * Signature, issuer, audience, nonce, and expiry verification are performed
 * earlier by `openid-client`.
 */
export function decodeJwt<TClaims>(jwt: string): TClaims {
  const parts = jwt.split('.');
  const payload = parts[1];

  if (parts.length !== 3 || !payload) {
    throw new TypeError('Invalid JWT payload.');
  }

  const normalized = payload.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(
    normalized.length + ((4 - (normalized.length % 4)) % 4),
    '=',
  );

  const decoded =
    typeof atob === 'function'
      ? atob(padded)
      : Buffer.from(padded, 'base64').toString('binary');

  const json = decodeURIComponent(
    Array.from(
      decoded,
      (char) => `%${char.charCodeAt(0).toString(16).padStart(2, '0')}`,
    ).join(''),
  );

  const parsed = JSON.parse(json) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new TypeError('Invalid JWT payload object.');
  }

  return parsed as TClaims;
}
