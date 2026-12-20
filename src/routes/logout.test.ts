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

  it.each([
    ['its origin', { origin: 'https://app.example.com' }],
    ['fetch metadata', { 'sec-fetch-site': 'same-origin' }],
    // A page whose referrer policy is no-referrer
    [
      'fetch metadata and a null origin',
      { origin: 'null', 'sec-fetch-site': 'same-origin' },
    ],
  ])("takes a post from the app's own page, by %s", async (_, headers) => {
    const store = mockStore();

    const response = await handler()(logout('', headers));

    expect(response.status).toBe(303);
    expect(store.delete).toHaveBeenCalledTimes(1);
  });

  // A preview deployment or another configured trusted host.
  it('takes a post from the page of a configured trusted host, returning to that host', async () => {
    const store = mockStore();

    const response = await handler(undefined, {
      trustedHosts: ['preview.example.dev'],
    })(
      new Request('https://preview.example.dev/auth/logout?returnTo=/bye', {
        method: 'POST',
        headers: { origin: 'https://preview.example.dev' },
      }),
    );

    expect(response.status).toBe(303);
    expect(store.delete).toHaveBeenCalledTimes(1);
    expect(response.headers.get('location')).toBe(
      'https://preview.example.dev/bye',
    );
  });

  it('refuses a logout post targeting an untrusted host', async () => {
    const store = mockStore();

    const response = await handler()(
      new Request('https://untrusted.example.dev/auth/logout', {
        method: 'POST',
        headers: { origin: 'https://untrusted.example.dev' },
      }),
    );

    expect(response.status).toBe(403);
    expect(store.delete).not.toHaveBeenCalled();
  });

  it("sends a single logout from a configured trusted host back to that host's registered URI", async () => {
    mockStore(session({ idToken: 'id-token-1' }));

    const response = await handler(
      { singleLogOut: true },
      { trustedHosts: ['*.example.dev'] },
    )(
      new Request('https://preview.example.dev/auth/logout', {
        method: 'POST',
      }),
    );

    const location = new URL(response.headers.get('location') ?? '');
    expect(location.searchParams.get('post_logout_redirect_uri')).toBe(
      'https://preview.example.dev/',
    );
  });

  // Auth routes on a configured trusted sibling host of the app's pages.
  it("takes a same-site post from the base URL's page to a trusted auth host", async () => {
    const store = mockStore();

    const response = await handler(undefined, {
      trustedHosts: ['auth.example.com'],
    })(
      new Request('https://auth.example.com/auth/logout', {
        method: 'POST',
        headers: {
          origin: 'https://app.example.com',
          'sec-fetch-site': 'same-site',
        },
      }),
    );

    expect(response.status).toBe(303);
    expect(store.delete).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['cross-site fetch metadata', { 'sec-fetch-site': 'cross-site' }],
    [
      'same-site fetch metadata',
      { origin: 'https://other.example.com', 'sec-fetch-site': 'same-site' },
    ],
    ['a null origin without fetch metadata', { origin: 'null' }],
  ])('refuses a post with %s, ending nothing', async (_, headers) => {
    const store = mockStore(session({ refreshToken: 'refresh-1' }));

    const response = await handler()(logout('', headers));

    expect(response.status).toBe(403);
    expect(store.delete).not.toHaveBeenCalled();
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

  // Its refresh token may still be valid at the provider.
  it('reads the session past its expiry', async () => {
    const store = mockStore(session({ refreshToken: 'refresh-1' }));

    await handler()(logout());

    expect(store.get).toHaveBeenCalledWith({ includeExpired: true });
    expect(revoked).toHaveLength(1);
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

  // The provider only returns to registered URIs.
  it("sends a single logout back to the registered URI, not the request's returnTo", async () => {
    mockStore(session({ idToken: 'id-token-1' }));

    const response = await handler({ singleLogOut: true })(
      logout('?returnTo=/settings'),
    );

    const location = new URL(response.headers.get('location') ?? '');
    expect(location.searchParams.get('post_logout_redirect_uri')).toBe(
      'https://app.example.com/',
    );
  });

  // RP-Initiated Logout allows client_id in place of id_token_hint.
  it.each([
    ['without an ID token', session()],
    ['without a session', undefined],
  ])('sends a single logout %s by client ID', async (_, stored) => {
    mockStore(stored);

    const response = await handler({ singleLogOut: true })(logout());

    const location = new URL(response.headers.get('location') ?? '');
    expect(location.origin + location.pathname).toBe(
      'https://id.example.com/oauth/logout',
    );
    expect(Object.fromEntries(location.searchParams)).toEqual({
      post_logout_redirect_uri: 'https://app.example.com/',
      client_id: 'client-id',
    });
  });

  it('logs out of the app alone without single logout', async () => {
    mockStore(session({ idToken: 'id-token-1' }));

    const response = await handler()(logout());

    expect(response.headers.get('location')).toBe('https://app.example.com/');
  });

  // Where single logout lands doesn't depend on whether the provider was there.
  it("logs out of the app alone when the provider has no end session endpoint, ignoring the request's returnTo", async () => {
    mockStore(session({ idToken: 'id-token-1', refreshToken: 'refresh-1' }));
    mocks.discoverOIDC.mockResolvedValue(
      provider(200, { end_session_endpoint: undefined }),
    );

    const response = await handler({ singleLogOut: true })(
      logout('?returnTo=/settings'),
    );

    expect(revoked).toHaveLength(1);
    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe('https://app.example.com/');
  });

  it("logs out of the app alone when openid-client refuses the provider's end session endpoint", async () => {
    mockStore(session({ idToken: 'id-token-1' }));
    mocks.discoverOIDC.mockResolvedValue(
      provider(200, { end_session_endpoint: 'http://id.example.com/logout' }),
    );

    const response = await handler({ singleLogOut: true })(logout());

    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe('https://app.example.com/');
  });

  it('logs out of the app alone when the provider cannot be discovered', async () => {
    const store = mockStore(
      session({ idToken: 'id-token-1', refreshToken: 'refresh-1' }),
    );
    mocks.discoverOIDC.mockRejectedValue(new Error('discovery failed'));

    const response = await handler({ singleLogOut: true })(logout());

    expect(store.delete).toHaveBeenCalledTimes(1);
    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe('https://app.example.com/');
  });

  it("doesn't wait on a provider that hangs", async () => {
    vi.useFakeTimers();
    try {
      mockStore(session({ idToken: 'id-token-1', refreshToken: 'refresh-1' }));
      const hanging = provider();
      let started!: () => void;
      const revoking = new Promise<void>((resolve) => {
        started = resolve;
      });
      hanging[oidc.customFetch] = () => {
        started();
        return new Promise<Response>(() => {});
      };
      mocks.discoverOIDC.mockResolvedValue(hanging);

      const pending = handler({ singleLogOut: true })(logout());
      await revoking;
      await vi.advanceTimersByTimeAsync(5_000);
      const response = await pending;

      // Revocation is abandoned; single logout still goes through the provider.
      expect(response.status).toBe(303);
      expect(new URL(response.headers.get('location') ?? '').pathname).toBe(
        '/oauth/logout',
      );
    } finally {
      vi.useRealTimers();
    }
  });
});

function handler(
  options?: Parameters<ReturnType<typeof logoutHandlerFactory>>[0],
  config?: Parameters<typeof createTestConfig>[0],
) {
  return logoutHandlerFactory({
    cookies: vi.fn(),
    config: createTestConfig(config),
  })(options);
}

function logout(search = '', headers: Record<string, string> = {}) {
  return new Request(LOGOUT + search, { method: 'POST', headers });
}

/** The provider, with its endpoints (but for any `metadata` overrides), its revocation endpoint answering `status`. */
function provider(
  status = 200,
  metadata: Partial<oidc.ServerMetadata> = {},
): oidc.Configuration {
  const configuration = new oidc.Configuration(
    {
      issuer: 'https://id.example.com',
      end_session_endpoint: 'https://id.example.com/oauth/logout',
      revocation_endpoint: 'https://id.example.com/oauth/revoke',
      ...metadata,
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
