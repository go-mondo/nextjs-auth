import { describe, expect, it } from 'vitest';
import { AccessTokenError, AccessTokenErrorCode } from './access-token';
import { redactSensitiveText } from './auth';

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
});
