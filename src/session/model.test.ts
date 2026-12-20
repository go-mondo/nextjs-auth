import { describe, expect, it } from 'vitest';
import { createIdToken } from '../test-utils';
import { fromTokenEndpointResponse, toPublicSession } from './model';
import {
  DEFAULT_ACCESS_TOKEN_LIFETIME,
  epoch,
  isTokenExpired,
  resolveTokenExpiresAt,
} from './utils';

describe('fromTokenEndpointResponse', () => {
  it('normalizes token endpoint responses and isolates provider extension fields', () => {
    const session = fromTokenEndpointResponse({
      id_token: createIdToken({
        name: 'Ada Lovelace',
        custom_claim: 'custom-value',
      }),
      access_token: 'access-token',
      expires_in: 120,
      refresh_token: 'refresh-token',
      scope: 'openid profile email',
      token_type: 'Bearer',
      vendor_extra: 'extra',
      // Attempted overwrites of reserved session fields must be isolated/ignored
      user: { tnt: 'evil', roles: ['superadmin'] },
      issuedAt: 9999999999,
      expiresAt: 9999999999,
      sid: 'forged-sid',
    });

    expect(session.user).toMatchObject({
      tnt: 'tenant',
      sub: 'user_123',
      email: 'user@example.com',
      name: 'Ada Lovelace',
      custom_claim: 'custom-value',
    });
    expect(session.user).not.toHaveProperty('roles');
    expect(session.authentication).toEqual({
      idToken: expect.any(String),
    });
    expect(session.authorization).toMatchObject({
      accessToken: 'access-token',
      refreshToken: 'refresh-token',
      scope: 'openid profile email',
      type: 'Bearer',
    });
    expect(session.authorization?.expiresAt).toBeGreaterThanOrEqual(
      Math.floor(Date.now() / 1000) + 119,
    );
    expect(session.sid).toEqual(expect.any(String));
    expect(session.sid).not.toBe('forged-sid');
    expect(session.extensions).toEqual({ vendor_extra: 'extra' });
    expect(session).not.toHaveProperty('vendor_extra');

    // Public projection never exposes tokens, sid, or extensions
    expect(toPublicSession(session)).toEqual({
      user: session.user,
      issuedAt: session.issuedAt,
      updatedAt: session.updatedAt,
      expiresAt: session.expiresAt,
    });
  });

  it('handles missing, invalid, and zero/negative token lifetimes consistently', () => {
    const now = epoch();
    expect(resolveTokenExpiresAt(undefined, now)).toBe(
      now + DEFAULT_ACCESS_TOKEN_LIFETIME,
    );
    expect(resolveTokenExpiresAt(null, now)).toBe(
      now + DEFAULT_ACCESS_TOKEN_LIFETIME,
    );
    expect(resolveTokenExpiresAt(600, now)).toBe(now + 600);
    expect(resolveTokenExpiresAt('600', now)).toBe(now + 600);
    expect(resolveTokenExpiresAt(0, now)).toBe(now);
    expect(resolveTokenExpiresAt(-10, now)).toBe(now);
    expect(resolveTokenExpiresAt(Number.NaN, now)).toBe(0);
    expect(resolveTokenExpiresAt(Number.POSITIVE_INFINITY, now)).toBe(0);
    expect(resolveTokenExpiresAt('not-a-number', now)).toBe(0);

    expect(isTokenExpired(Number.NaN, 60, now)).toBe(true);
    expect(isTokenExpired(Number.POSITIVE_INFINITY, 60, now)).toBe(true);
    expect(isTokenExpired(now, 60, now)).toBe(true);
    expect(isTokenExpired(now + 120, 60, now)).toBe(false);
  });

  it('throws when the id token is malformed', () => {
    expect(() =>
      fromTokenEndpointResponse({
        id_token: 'not-a-jwt',
      }),
    ).toThrow(TypeError);
  });
});
