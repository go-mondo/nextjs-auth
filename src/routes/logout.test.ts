import * as oidc from 'openid-client';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createTestConfig } from '../test-utils';

const mocks = vi.hoisted(() => ({
  discoverOIDC: vi.fn(),
  sessionStoreFactory: vi.fn(),
}));

vi.mock('../session/stores/stateless-store', () => ({
  sessionStoreFactory: mocks.sessionStoreFactory,
}));

vi.mock('../oauth/oidc', () => ({
  discoverOIDC: mocks.discoverOIDC,
}));

const { logoutHandlerFactory } = await import('./logout');

const LOGOUT = 'https://app.example.com/auth/logout';

/** The provider's revocation requests, as its endpoint received them. */
let revoked: { url: string; body: string }[];

describe('logoutHandlerFactory', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    revoked = [];
    mocks.discoverOIDC.mockResolvedValue(provider());
  });

  it('deletes the session and redirects to the app base URL', async () => {
    const store = mockStore();

    const response = await handler()(logout());

    expect(store.delete).toHaveBeenCalledTimes(1);
    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe('https://app.example.com/');
  });

  it('uses safe returnTo query values', async () => {
    mockStore();

    const response = await handler()(logout('?returnTo=/settings'));

    expect(response.headers.get('location')).toBe(
      'https://app.example.com/settings',
    );
  });

  it('ignores unsafe returnTo query values', async () => {
    mockStore();

    const response = await handler()(
      logout('?returnTo=https://evil.example.com'),
    );

    expect(response.headers.get('location')).toBe('https://app.example.com/');
  });

  // A link or image on any site could otherwise log the user out.
  it.each(['GET', 'HEAD'])('refuses a %s, ending nothing', async (method) => {
    const store = mockStore(session({ refreshToken: 'refresh-1' }));

    const response = await handler()(new Request(LOGOUT, { method }));

    expect(response.status).toBe(405);
    expect(response.headers.get('allow')).toBe('POST');
    expect(store.delete).not.toHaveBeenCalled();
    expect(revoked).toEqual([]);
  });

  it("refuses a post from another origin's page, ending nothing", async () => {
    const store = mockStore(session({ refreshToken: 'refresh-1' }));

    const response = await handler()(
      logout('', { origin: 'https://evil.example.com' }),
    );

    expect(response.status).toBe(403);
    expect(store.delete).not.toHaveBeenCalled();
    expect(revoked).toEqual([]);
  });

  it("takes a post from the app's own page", async () => {
    const store = mockStore();

    const response = await handler()(
      logout('', { origin: 'https://app.example.com' }),
    );

    expect(response.status).toBe(303);
    expect(store.delete).toHaveBeenCalledTimes(1);
  });

  it("revokes the session's refresh token at the provider", async () => {
    mockStore(session({ refreshToken: 'refresh-1' }));

    const response = await handler()(logout());

    expect(response.headers.get('location')).toBe('https://app.example.com/');
    expect(revoked).toHaveLength(1);
    expect(revoked[0]?.url).toBe('https://id.example.com/oauth/revoke');
    const body = new URLSearchParams(revoked[0]?.body);
    expect(body.get('token')).toBe('refresh-1');
    expect(body.get('token_type_hint')).toBe('refresh_token');
  });

  it('still logs out when the provider refuses the revocation', async () => {
    const store = mockStore(session({ refreshToken: 'refresh-1' }));
    mocks.discoverOIDC.mockResolvedValue(provider(500));

    const response = await handler()(logout());

    expect(revoked).toHaveLength(1);
    expect(store.delete).toHaveBeenCalledTimes(1);
    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe('https://app.example.com/');
  });

  it("sends a single logout through the provider's end session endpoint with the ID token", async () => {
    mockStore(session({ idToken: 'id-token-1' }));

    const response = await handler({ singleLogOut: true, returnTo: '/bye' })(
      logout(),
    );

    expect(response.status).toBe(303);
    const location = new URL(response.headers.get('location') ?? '');
    expect(location.origin + location.pathname).toBe(
      'https://id.example.com/oauth/logout',
    );
    expect(Object.fromEntries(location.searchParams)).toEqual({
      id_token_hint: 'id-token-1',
      post_logout_redirect_uri: 'https://app.example.com/bye',
      client_id: 'client-id',
    });
  });

  it.each([
    ['without single logout', {}, session({ idToken: 'id-token-1' })],
    ['without an ID token', { singleLogOut: true }, session()],
    ['without a session', { singleLogOut: true }, undefined],
  ])('logs out of the app alone %s', async (_, options, stored) => {
    mockStore(stored);

    const response = await handler(options)(logout());

    expect(response.headers.get('location')).toBe('https://app.example.com/');
  });
});

function handler(
  options?: Parameters<ReturnType<typeof logoutHandlerFactory>>[0],
) {
  return logoutHandlerFactory({ cookies: vi.fn(), config: createTestConfig() })(
    options,
  );
}

function logout(search = '', headers: Record<string, string> = {}) {
  return new Request(LOGOUT + search, { method: 'POST', headers });
}

/** The provider, with its endpoints, its revocation endpoint answering `status`. */
function provider(status = 200): oidc.Configuration {
  const configuration = new oidc.Configuration(
    {
      issuer: 'https://id.example.com',
      end_session_endpoint: 'https://id.example.com/oauth/logout',
      revocation_endpoint: 'https://id.example.com/oauth/revoke',
    },
    'client-id',
    'client-secret',
  );
  configuration[oidc.customFetch] = async (url, init) => {
    revoked.push({ url, body: String(init.body) });
    return new Response(null, { status });
  };
  return configuration;
}

function session(
  tokens: { idToken?: string; refreshToken?: string } = {},
): unknown {
  return {
    user: { tnt: 'tenant' },
    authentication: tokens.idToken ? { idToken: tokens.idToken } : undefined,
    authorization: {
      accessToken: 'access-1',
      expiresAt: 0,
      refreshToken: tokens.refreshToken,
    },
  };
}

function mockStore(stored?: unknown) {
  const store = {
    get: vi.fn().mockResolvedValue(stored),
    set: vi.fn(),
    delete: vi.fn(),
    touch: vi.fn(),
  };
  mocks.sessionStoreFactory.mockReturnValue(store);
  return store;
}
