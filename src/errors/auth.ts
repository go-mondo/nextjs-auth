/**
 * Redacts likely secrets, tokens, authorization headers, and sensitive query
 * parameters from diagnostic strings before attaching them to server-side
 * error messages.
 */
export function redactSensitiveText(input: string): string {
  return (
    input
      // Redact JWTs (three base64url segments starting with eyJ)
      .replace(
        /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g,
        '[REDACTED_JWT]',
      )
      // Redact iron-session / iron-webcrypto seals
      .replace(/\bFe26\.2\*\*[^\s;"']+/g, '[REDACTED_SEAL]')
      // Redact Bearer / Basic authorization headers
      .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*/gi, '$1 [REDACTED]')
      // Redact Cookie / Set-Cookie headers
      .replace(/\b((?:set-)?cookie)\s*:\s*[^\r\n]+/gi, '$1: [REDACTED]')
      // Redact JSON-encoded sensitive fields
      .replace(
        /"(access_token|refresh_token|id_token|client_secret|code_verifier|code|token|secret|password|cookie|authorization)"\s*:\s*"[^"]*"/gi,
        '"$1":"[REDACTED]"',
      )
      // Redact sensitive query/body key=value pairs
      .replace(
        /\b(access_token|refresh_token|id_token|client_secret|code_verifier|code|token|secret|password|cookie|authorization)=([^&\s;"']+)/gi,
        '$1=[REDACTED]',
      )
  );
}

function appendCause(errorMessage: string, cause?: unknown): string {
  if (cause === undefined || cause === null) return errorMessage;
  const rawMessage =
    typeof cause === 'object' &&
    'message' in cause &&
    typeof (cause as { message: unknown }).message === 'string'
      ? (cause as { message: string }).message
      : typeof cause === 'string'
        ? cause
        : String(cause);
  if (!rawMessage) return errorMessage;
  const separator = errorMessage.endsWith('.') ? '' : '.';
  return `${errorMessage}${separator} CAUSE: ${redactSensitiveText(rawMessage)}`;
}

const AUTH_ERROR_BRAND = Symbol.for('@go-mondo/auth-js/AuthError');

type AuthErrorOptions = {
  code: string;
  message: string;
  name: string;
  cause?: Error;
  status?: number;
};

/**
 * The base class for all SDK errors.
 *
 * Subclasses expose stable machine-readable codes for application-level error
 * handling. `publicMessage` is safe for client-facing HTTP responses; `message`
 * includes redacted cause details for server-side diagnostics.
 */
export abstract class AuthError extends Error {
  /**
   * A machine-readable error code that remains stable within a major version of the SDK. You
   * should rely on this error code to handle errors. In contrast, the error message is not part of
   * the API and can change anytime. Do **not** parse or otherwise rely on the error message to
   * handle errors.
   */
  public readonly code: string;

  /**
   * The error class name.
   */
  public readonly name: string;

  /**
   * Sanitized, stable message safe to return in public HTTP responses without
   * exposing underlying provider or transport diagnostics.
   */
  public readonly publicMessage: string;

  /**
   * The underlying error, if any (for server-side diagnostics only).
   */
  public readonly cause?: Error;

  /**
   * The HTTP status code, if any.
   */
  public readonly status?: number;

  /**
   * @param options - Error metadata used by SDK-specific subclasses.
   */
  constructor(options: AuthErrorOptions) {
    /* c8 ignore next */
    super(appendCause(options.message, options.cause));
    this.code = options.code;
    this.name = options.name;
    this.publicMessage = options.message;
    this.cause = options.cause;
    this.status = options.status;
    Object.defineProperty(this, AUTH_ERROR_BRAND, {
      value: options.name,
      enumerable: false,
    });
  }

  protected static readonly brandName: string = 'AuthError';

  static [Symbol.hasInstance](instance: unknown): boolean {
    if (typeof instance !== 'object' || instance === null) {
      return false;
    }
    // biome-ignore lint/complexity/noThisInStatic: polymorphic instanceof across AuthError subclasses
    if (Object.prototype.isPrototypeOf.call(this.prototype, instance)) {
      return true;
    }
    const brand = (instance as Record<symbol, unknown>)[AUTH_ERROR_BRAND];
    if (typeof brand !== 'string') {
      return false;
    }
    // biome-ignore lint/complexity/noThisInStatic: distinguish AuthError base from concrete subclasses
    if (this === AuthError) {
      return true;
    }
    // User-defined subclasses inherit brandName from their parent; only match
    // across bundles when the constructor defines its own brandName.
    // biome-ignore lint/complexity/noThisInStatic: check own static brandName on concrete SDK subclasses
    if (!Object.hasOwn(this, 'brandName')) {
      return false;
    }
    // biome-ignore lint/complexity/noThisInStatic: match explicit brandName across bundled/renamed classes
    return brand === this.brandName;
  }
}
