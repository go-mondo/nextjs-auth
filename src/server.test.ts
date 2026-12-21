import * as oidc from 'openid-client';
import { assert, describe, expect, it, vi } from 'vitest';
import { NO_STORE_CACHE_CONTROL } from './http/url';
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
  it('keeps error redirects on a validated preview origin and falls back for untrusted hosts', async () => {
    const preview = 'https://preview.example.com';
    const visit = browser(
      createAuthHandler(
        createTestConfig({
          trustedHosts: [`${preview}:443`],
          routes: {
            authorizationError: '/denied',
            callbackError: '/failed',
            loginError: '/login-failed',
          },
        }),
      ),
    );
    const login = await visit(`${preview}/auth/login`);
    const location = login.headers.get('location');
    assert(location);
    const state = new URL(location).searchParams.get('state');
    const denial = await visit(
      `${preview}/auth/callback?error=access_denied&state=${state}`,
    );
    expect(denial.headers.get('location')).toBe(
      `${preview}/denied?error=access_denied`,
    );
    const missing = await visit(`${preview}/auth/callback`);
    expect(missing.headers.get('location')).toBe(
      `${preview}/failed?error=callback_error`,
    );
    const tooLong = await visit(
      `${preview}/auth/login?returnTo=/${'x'.repeat(2000)}`,
    );
    expect(tooLong.headers.get('location')).toBe(
      `${preview}/login-failed?error=login_error`,
    );
    const untrusted = await visit('https://other.example.com/auth/callback');
    expect(untrusted.headers.get('location')).toBe(
      `${origin}/failed?error=callback_error`,
    );
  });

  it('carries bound cookies through login, callback, session, resource refresh and logout', async () => {
    const handle = createAuthHandler(createTestConfig());
    const visit = browser(handle);
    const login = await visit('/auth/login?returnTo=/apps/123');
    expect(login.status).toBe(303);
    expect(login.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    const location = login.headers.get('location');
    assert(location);
    const authorize = new URL(location);
    expect(authorize.searchParams.get('code_challenge_method')).toBe('S256');
    // Only the verification cookie is written; any existing session is preserved.
    expect(login.headers.getSetCookie()).toHaveLength(1);

    const grant = vi.mocked(oidc.authorizationCodeGrant);
    grant.mockResolvedValue({
      access_token: 'sign-in',
      token_type: 'bearer',
      id_token: createIdToken(),
      expires_in: 3600,
      refresh_token: 'first',
    } as Awaited<ReturnType<typeof oidc.authorizationCodeGrant>>);
    const callback = await visit(
      `/auth/callback?code=accepted&state=${authorize.searchParams.get('state')}`,
    );
    expect(grant.mock.calls[0]?.[2]).toMatchObject({
      expectedState: authorize.searchParams.get('state'),
      expectedNonce: authorize.searchParams.get('nonce'),
      pkceCodeVerifier: expect.any(String),
    });
    expect(callback.status).toBe(303);
    expect(callback.headers.get('location')).toBe(`${origin}/apps/123`);
    // 3 active session cookies + 1 cleared transaction cookie + unseen chunk clears
    const activeCallbackCookies = callback.headers
      .getSetCookie()
      .filter((cookie) => !cookie.includes('Max-Age=0'));
    expect(activeCallbackCookies).toHaveLength(3);

    const session = await visit('/auth/session');
    expect(Object.keys(await session.json()).sort()).toEqual([
      'expiresAt',
      'issuedAt',
      'updatedAt',
      'user',
    ]);
    expect(session.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    // Touching writes only the Touch overlay cookie so concurrent refreshes and logins are not clobbered.
    expect(session.headers.getSetCookie()).toHaveLength(1);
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
    // Only the Refresh overlay cookie is written for a refresh rotation.
    expect(scoped.headers.getSetCookie()).toHaveLength(1);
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
    // Clears the 3 base session cookies plus the Touch and Refresh overlay cookies.
    expect(logout.headers.getSetCookie()).toHaveLength(5);
    expect(
      vi.mocked(oidc.tokenRevocation).mock.calls.map((call) => call[1]),
    ).toEqual(['second']);
    expect((await visit('/auth/session')).status).toBe(401);
  });

  it('uses the newest rotation on a cold worker after reversed refresh responses', async () => {
    let handle = createAuthHandler(createTestConfig());
    let releaseFirst!: () => void;
    const delayed = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });
    const visit = browser(async (request) => {
      const response = await handle(request);
      if (
        new URL(request.url).pathname === '/auth/access-token' &&
        (await response.clone().json()).accessToken === 'access1'
      ) {
        await delayed;
      }
      return response;
    });
    const login = await visit('/auth/login');
    const state = new URL(login.headers.get('location') ?? '').searchParams.get(
      'state',
    );
    vi.mocked(oidc.authorizationCodeGrant).mockResolvedValueOnce({
      id_token: createIdToken(),
      token_type: 'bearer',
      access_token: 'access0',
      refresh_token: 'r0',
      expires_in: 600,
    } as Awaited<ReturnType<typeof oidc.authorizationCodeGrant>>);
    expect((await visit(`/auth/callback?code=ok&state=${state}`)).status).toBe(
      303,
    );
    const refresh = vi.mocked(oidc.refreshTokenGrant);
    for (let i = 1; i <= 3; i++) {
      refresh.mockResolvedValueOnce({
        access_token: `access${i}`,
        refresh_token: `r${i}`,
        token_type: 'bearer',
        expires_in: 600,
      } as Awaited<ReturnType<typeof oidc.refreshTokenGrant>>);
    }
    const post = {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ refresh: true }),
    };
    const requests = [
      visit('/auth/access-token', post),
      visit('/auth/access-token', post),
    ];
    const firstDelivered = await Promise.race(requests);
    releaseFirst();
    await Promise.all(requests);
    expect(await firstDelivered.json()).toMatchObject({
      accessToken: 'access2',
    });
    // Discard both the in-process queue and the backup of sealed updates.
    handle = createAuthHandler(createTestConfig());
    expect((await visit('/auth/access-token', post)).status).toBe(200);
    expect(refresh.mock.calls.slice(-3).map((call) => call[1])).toEqual([
      'r0',
      'r1',
      'r2',
    ]);
  });

  it('persists rotation across cold workers when the full access token cannot be cached', async () => {
    // Every request uses a fresh config, so no in-memory grant queue can hide a lost rotation.
    const visit = browser((request) =>
      createAuthHandler(createTestConfig())(request),
    );
    const login = await visit('/auth/login');
    const location = login.headers.get('location');
    assert(location);
    const state = new URL(location).searchParams.get('state');
    vi.mocked(oidc.authorizationCodeGrant).mockResolvedValueOnce({
      id_token: createIdToken(),
      token_type: 'bearer',
      access_token: 'a'.repeat(2000),
      refresh_token: 'initial',
      expires_in: 600,
    } as Awaited<ReturnType<typeof oidc.authorizationCodeGrant>>);
    expect((await visit(`/auth/callback?code=ok&state=${state}`)).status).toBe(
      303,
    );
    const refresh = vi.mocked(oidc.refreshTokenGrant);
    for (const [credential, size] of [
      ['rotated', 2000],
      ['next', 5000],
      ['last', 100],
    ] as const) {
      refresh.mockResolvedValueOnce({
        access_token: 'b'.repeat(size),
        refresh_token: credential,
        token_type: 'bearer',
        expires_in: 600,
      } as Awaited<ReturnType<typeof oidc.refreshTokenGrant>>);
    }
    const first = await visit('/auth/access-token', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ refresh: true }),
    });
    expect(await first.json()).toMatchObject({ accessToken: 'b'.repeat(2000) });
    for (const size of [5000, 100, 100]) {
      const result = await visit('/auth/access-token');
      expect(await result.json()).toMatchObject({
        accessToken: 'b'.repeat(size),
      });
    }
    expect(refresh.mock.calls.slice(-3).map((call) => call[1])).toEqual([
      'initial',
      'rotated',
      'next',
    ]);
  });

  it('preserves an existing session across cancelled login, provider failure, and replaces it on explicit account switching', async () => {
    const handle = createAuthHandler(createTestConfig());
    const visit = browser(handle);
    const grant = vi.mocked(oidc.authorizationCodeGrant);

    // Sign in as user A
    const loginA = await visit('/auth/login');
    const stateA = new URL(
      loginA.headers.get('location') ?? '',
    ).searchParams.get('state');
    grant.mockResolvedValueOnce({
      access_token: 'token-a',
      token_type: 'Bearer',
      id_token: createIdToken({ sub: 'user_a', email: 'a@example.com' }),
      expires_in: 3600,
    } as Awaited<ReturnType<typeof oidc.authorizationCodeGrant>>);
    await visit(`/auth/callback?code=code-a&state=${stateA}`);
    expect((await (await visit('/auth/session')).json()).user.sub).toBe(
      'user_a',
    );

    // Start replacement login and cancel (access_denied) -> user A remains signed in
    const loginCancel = await visit('/auth/login');
    const stateCancel = new URL(
      loginCancel.headers.get('location') ?? '',
    ).searchParams.get('state');
    const denied = await visit(
      `/auth/callback?error=access_denied&state=${stateCancel}`,
    );
    expect(denied.status).toBe(403);
    expect((await (await visit('/auth/session')).json()).user.sub).toBe(
      'user_a',
    );

    // Start replacement login and encounter provider failure -> user A remains signed in
    const loginFail = await visit('/auth/login');
    const stateFail = new URL(
      loginFail.headers.get('location') ?? '',
    ).searchParams.get('state');
    grant.mockRejectedValueOnce(new Error('provider down'));
    const failed = await visit(`/auth/callback?code=bad&state=${stateFail}`);
    expect(failed.status).toBe(500);
    expect((await (await visit('/auth/session')).json()).user.sub).toBe(
      'user_a',
    );

    // Explicit account switch succeeds -> session cleanly replaced by user B
    const loginB = await visit('/auth/login');
    const stateB = new URL(
      loginB.headers.get('location') ?? '',
    ).searchParams.get('state');
    grant.mockResolvedValueOnce({
      access_token: 'token-b',
      token_type: 'Bearer',
      id_token: createIdToken({ sub: 'user_b', email: 'b@example.com' }),
      expires_in: 3600,
    } as Awaited<ReturnType<typeof oidc.authorizationCodeGrant>>);
    const switched = await visit(`/auth/callback?code=code-b&state=${stateB}`);
    expect(switched.status).toBe(303);
    expect((await (await visit('/auth/session')).json()).user.sub).toBe(
      'user_b',
    );
  });

  it('rejects POST requests to /auth/login so bodies are never forwarded', async () => {
    const visit = browser(createAuthHandler(createTestConfig()));
    const response = await visit('/auth/login', {
      method: 'POST',
      body: 'secret=1',
    });
    expect(response.status).toBe(405);
    expect(response.headers.get('allow')).toBe('GET');
  });

  it('splits a session part over the cookie limit across cookies, and signs in', async () => {
    const visit = browser(createAuthHandler(createTestConfig()));
    const login = await visit('/auth/login');
    const location = login.headers.get('location');
    assert(location);
    const state = new URL(location).searchParams.get('state');
    assert(state);
    vi.mocked(oidc.authorizationCodeGrant).mockResolvedValueOnce({
      access_token: 'x'.repeat(3500),
      token_type: 'bearer',
      id_token: createIdToken(),
      expires_in: 3600,
    } as Awaited<ReturnType<typeof oidc.authorizationCodeGrant>>);
    const signedIn = await visit(`/auth/callback?code=accepted&state=${state}`);
    expect(signedIn.status).toBe(303);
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
      error_description: 'Callback handler failed.',
    });
    const fields = failed.headers.getSetCookie();
    expect(fields).toHaveLength(1);
    expect(fields[0]).toContain('Verification.');
    expect(fields[0]).toContain('Max-Age=0');
    expect((await visit('/auth/session')).status).toBe(401);
  });

  it('returns 400 for a code callback without its login transaction', async () => {
    const visit = browser(createAuthHandler(createTestConfig()));
    const failed = await visit('/auth/callback?code=expired&state=old');
    expect(failed.status).toBe(400);
    expect(await failed.json()).toEqual({
      error: 'ERR_CALLBACK_HANDLER_FAILURE',
      error_description: 'Callback handler failed.',
    });
  });

  it.each(['error=access_denied', 'code=accepted'])(
    'rejects %s with mismatched state while preserving unrelated active logins',
    async (result) => {
      const visit = browser(createAuthHandler(createTestConfig()));
      const login = await visit('/auth/login');
      const state = new URL(
        login.headers.get('location') ?? '',
      ).searchParams.get('state');
      assert(state);

      const refused = await visit(`/auth/callback?${result}&state=wrong`);
      expect(refused.status).toBe(400);
      expect(await refused.json()).toEqual({
        error: 'ERR_CALLBACK_HANDLER_FAILURE',
        error_description: 'Callback handler failed.',
      });
      expect(refused.headers.getSetCookie()).toHaveLength(0);

      // The legitimate login transaction is still intact and completes cleanly.
      vi.mocked(oidc.authorizationCodeGrant).mockResolvedValueOnce({
        access_token: 'sign-in',
        token_type: 'bearer',
        id_token: createIdToken(),
        expires_in: 3600,
      } as Awaited<ReturnType<typeof oidc.authorizationCodeGrant>>);
      const completed = await visit(`/auth/callback?code=valid&state=${state}`);
      expect(completed.status).toBe(303);
    },
  );

  it('refuses unsupported methods', async () => {
    const visit = browser(createAuthHandler(createTestConfig()));
    expect((await visit('/auth/logout', { method: 'DELETE' })).status).toBe(
      405,
    );
  });
});
