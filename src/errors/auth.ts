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
      // Redact Bearer / Basic authorization headers
      .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*/gi, '$1 [REDACTED]')
      // Redact sensitive query/body key=value pairs
      .replace(
        /\b(access_token|refresh_token|id_token|client_secret|code_verifier|code|token|secret|password|cookie|authorization)=([^&\s;"']+)/gi,
        '$1=[REDACTED]',
      )
  );
}

function appendCause(errorMessage: string, cause?: Error): string {
  if (!cause) return errorMessage;
  const separator = errorMessage.endsWith('.') ? '' : '.';
  return `${errorMessage}${separator} CAUSE: ${redactSensitiveText(cause.message)}`;
}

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
  }
}
