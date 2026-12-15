import * as oidc from 'openid-client';
import { assert, describe, expect, it, vi } from 'vitest';
import { createAuthHandler } from './server';
import { createIdToken, createTestConfig } from './test-utils';

// Exercise real SDK routes, PKCE generation, cookie encryption and refresh
// persistence. Stub only the exchanges that require an external issuer.
vi.mock('openid-client', async (load) => ({
  ...(await load<typeof import('openid-client')>()),
  authorizationCodeGrant: vi.fn(),
  refreshTokenGrant: vi.fn(),
  tokenRevocation: vi.fn(),
}));
vi.mock('./oauth/oidc', async () => {
  const { Configuration } = await import('openid-client');
  return {
    discoverOIDC: async () =>
      new Configuration(
        {
          issuer: 'https://id.example.com',
          authorization_endpoint: 'https://id.example.com/authorize',
        },
        'client-id',
      ),
  };
});

const origin = 'https://app.example.com';
function browser(handle: (request: Request) => Promise<Response>) {
  const cookies = new Map<string, string>();
  return async (path: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    headers.set(
      'cookie',
      [...cookies].map(([name, value]) => `${name}=${value}`).join('; '),
    );
    const response = await handle(
      new Request(new URL(path, origin), { ...init, headers }),
    );
    for (const field of response.headers.getSetCookie()) {
      const pair = field.split(';')[0];
      assert(pair);
      const index = pair.indexOf('=');
      const name = pair.slice(0, index);
      const value = pair.slice(index + 1);
      if (value) cookies.set(name, value);
      else cookies.delete(name);
    }
    return response;
  };
}

describe('standalone auth handler', () => {
  it('carries independent cookies through login, callback, session, resource refresh and logout', async () => {
    const handle = createAuthHandler(createTestConfig());
    const visit = browser(handle);
    const login = await visit('/auth/login?returnTo=/apps/123');
    const location = login.headers.get('location');
    assert(location);
    const authorize = new URL(location);
    expect(authorize.searchParams.get('code_challenge_method')).toBe('S256');
    expect(login.headers.getSetCookie()).toHaveLength(4);
    const grant = vi.mocked(oidc.authorizationCodeGrant);
    grant.mockResolvedValue({
      access_token: 'sign-in',
      token_type: 'bearer',
      id_token: createIdToken(),
      expires_in: 3600,
      refresh_token: 'first',
    } as Awaited<ReturnType<typeof oidc.authorizationCodeGrant>>);
    const callback = await visit(
      '/auth/callback?code=accepted&state=' +
        authorize.searchParams.get('state'),
    );
    expect(grant.mock.calls[0]?.[2]).toMatchObject({
      expectedState: authorize.searchParams.get('state'),
      expectedNonce: authorize.searchParams.get('nonce'),
      pkceCodeVerifier: expect.any(String),
    });
    expect(callback.status).toBe(307);
    expect(callback.headers.get('location')).toBe(`${origin}/apps/123`);
    expect(callback.headers.getSetCookie()).toHaveLength(4);

    const session = await visit('/auth/session');
    expect(Object.keys(await session.json()).sort()).toEqual([
      'expiresAt',
      'issuedAt',
      'updatedAt',
      'user',
    ]);
    expect(session.headers.get('cache-control')).toBe('no-store');
    expect(session.headers.getSetCookie()).toHaveLength(3);
    expect((await browser(handle)('/auth/session')).status).toBe(401);

    const refresh = vi.mocked(oidc.refreshTokenGrant);
    refresh.mockResolvedValue({
      access_token: 'workspace-access',
      token_type: 'bearer',
      refresh_token: 'second',
      expires_in: 3600,
    } as Awaited<ReturnType<typeof oidc.refreshTokenGrant>>);
    const resource = 'https://api.example.com/workspaces/one';
    async function workspaceToken() {
      return visit('/auth/access-token', {
        method: 'POST',
        body: JSON.stringify({ resource }),
        headers: { 'content-type': 'application/json' },
      });
    }
    const scoped = await workspaceToken();
    expect(await scoped.json()).toMatchObject({
      resource,
      accessToken: 'workspace-access',
    });
    expect(scoped.headers.getSetCookie()).toHaveLength(3);
    expect(refresh.mock.calls[0]?.[2]?.toString()).toBe(
      new URLSearchParams({ resource }).toString(),
    );
    await workspaceToken();
    expect(refresh.mock.calls.map((call) => call[1])).toEqual([
      'first',
      'second',
    ]);
    expect(await (await visit('/auth/access-token')).json()).toMatchObject({
      accessToken: 'sign-in',
    });

    const logout = await visit('/auth/logout', { method: 'POST' });
    expect(logout.headers.getSetCookie()).toHaveLength(3);
    // The latest refresh token the session held is revoked with it
    expect(
      vi.mocked(oidc.tokenRevocation).mock.calls.map((call) => call[1]),
    ).toEqual(['second']);
    expect((await visit('/auth/session')).status).toBe(401);
  });

  it('splits a session part over the cookie limit across cookies, and signs in', async () => {
    const visit = browser(createAuthHandler(createTestConfig()));
    const login = await visit('/auth/login');
    const location = login.headers.get('location');
    assert(location);
    const state = new URL(location).searchParams.get('state');
    assert(state);
    vi.mocked(oidc.authorizationCodeGrant).mockResolvedValueOnce({
      access_token: 'x'.repeat(6000),
      token_type: 'bearer',
      id_token: createIdToken(),
      expires_in: 3600,
    } as Awaited<ReturnType<typeof oidc.authorizationCodeGrant>>);
    const signedIn = await visit(`/auth/callback?code=accepted&state=${state}`);
    expect(signedIn.status).toBe(307);
    const fields = signedIn.headers.getSetCookie();
    expect(
      fields.some((field) => field.startsWith('__Host-Mondo.Authorization.1=')),
    ).toBe(true);
    for (const field of fields) expect(field.length).toBeLessThanOrEqual(4096);
    expect((await visit('/auth/session')).status).toBe(200);
  });

  it('publishes only transaction cleanup when a session cookie is too large', async () => {
    const visit = browser(createAuthHandler(createTestConfig()));
    const login = await visit('/auth/login');
    const location = login.headers.get('location');
    assert(location);
    const state = new URL(location).searchParams.get('state');
    assert(state);
    vi.mocked(oidc.authorizationCodeGrant).mockResolvedValueOnce({
      access_token: 'x'.repeat(60000),
      token_type: 'bearer',
      id_token: createIdToken(),
      expires_in: 3600,
    } as Awaited<ReturnType<typeof oidc.authorizationCodeGrant>>);
    const failed = await visit(`/auth/callback?code=accepted&state=${state}`);
    expect(failed.status).toBe(500);
    expect(await failed.json()).toEqual({
      error: 'ERR_CALLBACK_HANDLER_FAILURE',
    });
    const fields = failed.headers.getSetCookie();
    expect(fields).toHaveLength(1);
    expect(fields[0]).toContain('Verification=;');
    expect(fields[0]).toContain('Max-Age=0');
    expect((await visit('/auth/session')).status).toBe(401);
  });

  it('returns 400 for a code callback without its login transaction', async () => {
    const visit = browser(createAuthHandler(createTestConfig()));
    const failed = await visit('/auth/callback?code=expired&state=old');
    expect(failed.status).toBe(400);
    expect(await failed.json()).toEqual({
      error: 'ERR_CALLBACK_HANDLER_FAILURE',
    });
  });

  it.each([
    'error=access_denied',
    'code=accepted',
  ])('clears the transaction for %s with mismatched state', async (result) => {
    const visit = browser(createAuthHandler(createTestConfig()));
    await visit('/auth/login');
    const refused = await visit(`/auth/callback?${result}&state=wrong`);
    expect(refused.status).toBe(400);
    expect(await refused.json()).toEqual({
      error: 'ERR_CALLBACK_HANDLER_FAILURE',
    });
    expect(refused.headers.getSetCookie()).toHaveLength(1);
    expect(refused.headers.getSetCookie()[0]).toContain('Max-Age=0');
  });

  it('refuses unsupported methods', async () => {
    const visit = browser(createAuthHandler(createTestConfig()));
    expect((await visit('/auth/logout', { method: 'DELETE' })).status).toBe(
      405,
    );
  });
});
