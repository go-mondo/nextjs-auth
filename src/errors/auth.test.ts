import { describe, expect, it } from 'vitest';
import { Session } from '../session/model';
import { AccessTokenError, AccessTokenErrorCode } from './access-token';
import { AuthError, redactSensitiveText } from './auth';
import { FetchAccessTokenError } from './client';
import { ConfigError } from './config';
import {
  CallbackHandlerError,
  type HandlerErrorCause,
  LoginHandlerError,
  LogoutHandlerError,
} from './handlers';
import { MissingStateParamError } from './state';

describe('AuthError and redactSensitiveText', () => {
  it('redacts tokens, JWTs, bearer headers, and sensitive query parameters', () => {
    const raw =
      'Upstream failed with Authorization: Bearer secretToken123 and https://id.example.com/cb?code=abc123&refresh_token=rt_999&client_secret=cs_111 jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig';
    const redacted = redactSensitiveText(raw);

    expect(redacted).not.toContain('secretToken123');
    expect(redacted).not.toContain('abc123');
    expect(redacted).not.toContain('rt_999');
    expect(redacted).not.toContain('cs_111');
    expect(redacted).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(redacted).toContain('Bearer [REDACTED]');
    expect(redacted).toContain('code=[REDACTED]');
    expect(redacted).toContain('refresh_token=[REDACTED]');
    expect(redacted).toContain('client_secret=[REDACTED]');
    expect(redacted).toContain('[REDACTED_JWT]');
  });

  it('keeps publicMessage free of underlying causes while redacting server-side diagnostics', () => {
    const error = new AccessTokenError(
      AccessTokenErrorCode.FAILED_REFRESH_GRANT,
      'The refresh grant failed.',
      new Error('Failed with refresh_token=super-secret-value'),
    );

    expect(error.publicMessage).toBe('The refresh grant failed.');
    expect(error.message).toContain(
      'CAUSE: Failed with refresh_token=[REDACTED]',
    );
    expect(error.message).not.toContain('super-secret-value');
  });

  it('does not falsely match parent SDK instances against user-defined subclasses', () => {
    class CustomConfigError extends ConfigError {}
    class CustomAccessTokenError extends AccessTokenError {}
    class CustomSession extends Session {}
    class CustomMissingStateParamError extends MissingStateParamError {}

    const baseConfig = new ConfigError([{ message: 'bad' }]);
    const subConfig = new CustomConfigError([{ message: 'bad' }]);
    expect(baseConfig instanceof CustomConfigError).toBe(false);
    expect(subConfig instanceof CustomConfigError).toBe(true);
    expect(subConfig instanceof ConfigError).toBe(true);
    expect(subConfig instanceof AuthError).toBe(true);

    const baseToken = new AccessTokenError(
      AccessTokenErrorCode.INVALID_REQUEST,
      'bad',
    );
    const subToken = new CustomAccessTokenError(
      AccessTokenErrorCode.INVALID_REQUEST,
      'bad',
    );
    expect(baseToken instanceof CustomAccessTokenError).toBe(false);
    expect(subToken instanceof CustomAccessTokenError).toBe(true);
    expect(subToken instanceof AccessTokenError).toBe(true);
    expect(subToken instanceof AuthError).toBe(true);

    const props = {
      user: { tnt: 't', sub: 'u' },
      issuedAt: 1,
      updatedAt: 1,
      expiresAt: 100,
    };
    const baseSession = new Session(props);
    const subSession = new CustomSession(props);
    expect(baseSession instanceof CustomSession).toBe(false);
    expect(subSession instanceof CustomSession).toBe(true);
    expect(subSession instanceof Session).toBe(true);

    const baseState = new MissingStateParamError();
    const subState = new CustomMissingStateParamError();
    expect(baseState instanceof CustomMissingStateParamError).toBe(false);
    expect(subState instanceof CustomMissingStateParamError).toBe(true);
    expect(subState instanceof MissingStateParamError).toBe(true);

    class CustomFetchError extends FetchAccessTokenError {}
    const baseFetch = new FetchAccessTokenError(401, 'ERR', 'msg');
    const subFetch = new CustomFetchError(401, 'ERR', 'msg');
    expect(baseFetch instanceof CustomFetchError).toBe(false);
    expect(subFetch instanceof CustomFetchError).toBe(true);
    expect(subFetch instanceof FetchAccessTokenError).toBe(true);
    expect(subFetch instanceof AuthError).toBe(true);
  });

  it('constructs browser and server errors cleanly when V8 Error.captureStackTrace is absent', () => {
    const original = Error.captureStackTrace;
    (Error as { captureStackTrace?: unknown }).captureStackTrace = undefined;
    try {
      const fetchErr = new FetchAccessTokenError(401, 'ERR_MISSING', 'nope');
      const tokenErr = new AccessTokenError(
        AccessTokenErrorCode.INVALID_REQUEST,
        'bad',
      );
      const configErr = new ConfigError([{ message: 'bad' }]);
      expect(fetchErr).toBeInstanceOf(FetchAccessTokenError);
      expect(tokenErr).toBeInstanceOf(AccessTokenError);
      expect(configErr).toBeInstanceOf(ConfigError);
    } finally {
      Error.captureStackTrace = original;
    }
  });

  it('wraps non-Error and message-less handler causes safely without throwing TypeError', () => {
    const strErr = new CallbackHandlerError(
      'plain string failure' as unknown as HandlerErrorCause,
    );
    expect(strErr).toBeInstanceOf(CallbackHandlerError);
    expect(strErr.message).toContain('CAUSE: plain string failure');

    const nullErr = new LoginHandlerError(null as unknown as HandlerErrorCause);
    expect(nullErr).toBeInstanceOf(LoginHandlerError);
    expect(nullErr.status).toBeUndefined();

    const objErr = new LogoutHandlerError({
      status: 503,
    } as unknown as HandlerErrorCause);
    expect(objErr).toBeInstanceOf(LogoutHandlerError);
    expect(objErr.status).toBe(503);
  });

  it('redacts JSON-encoded secrets, iron-session seals, and Cookie/Set-Cookie headers', () => {
    const raw =
      'Body {"refresh_token":"rt_json_secret","client_secret":"cs_json_secret"} seal=Fe26.2**abc123def456\nCookie: __Host-Mondo.Session=supersecret\nSet-Cookie: __Host-Mondo.Session=anothersecret; HttpOnly';
    const redacted = redactSensitiveText(raw);

    expect(redacted).not.toContain('rt_json_secret');
    expect(redacted).not.toContain('cs_json_secret');
    expect(redacted).not.toContain('abc123def456');
    expect(redacted).not.toContain('supersecret');
    expect(redacted).not.toContain('anothersecret');
    expect(redacted).toContain('"refresh_token":"[REDACTED]"');
    expect(redacted).toContain('"client_secret":"[REDACTED]"');
    expect(redacted).toContain('[REDACTED_SEAL]');
    expect(redacted).toContain('Cookie: [REDACTED]');
    expect(redacted).toContain('Set-Cookie: [REDACTED]');
  });
});
