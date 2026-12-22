import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NO_STORE_CACHE_CONTROL } from './http/url';
import { Session } from './session/model';
import { epoch } from './session/utils';
import { testSecret } from './test-utils';

const mocks = vi.hoisted(() => ({
  sessionStoreFactory: vi.fn(),
}));

vi.mock('./session/stores/stateless-store', () => ({
  sessionStoreFactory: mocks.sessionStoreFactory,
}));

const { createAuth } = await import('./client');

describe('MondoAuthClient', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('defers configuration validation until config is used', () => {
    const auth = createAuth();

    expect(() => auth.handleAuth()).not.toThrow();
    expect(() => auth.config).toThrow(
      'Invalid @go-mondo/auth-js configuration',
    );
  });

  it('returns sanitized 404s for unmatched auth routes and disabled access-token routes', async () => {
    const auth = createConfiguredAuth();

    const response = await auth.handleAuth()(
      new Request('https://app.example.com/auth/unknown'),
    );

    expect(response.status).toBe(404);
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    await expect(response.json()).resolves.toEqual({
      error: 'NotFound',
      error_description: 'No Mondo auth route is configured for this path.',
    });

    // Disabled via handleAuth option
    const disabledByOption = await auth.handleAuth({ accessToken: false })(
      new Request('https://app.example.com/auth/access-token'),
    );
    expect(disabledByOption.status).toBe(404);

    // Disabled via config.routes.accessToken: false
    const serverOnlyAuth = createAuth({
      secret: testSecret,
      issuerBaseURL: 'https://id.example.com',
      baseURL: 'https://app.example.com',
      clientId: 'client-id',
      clientSecret: 'client-secret',
      routes: { accessToken: false },
    });
    const disabledByConfig = await serverOnlyAuth.handleAuth()(
      new Request('https://app.example.com/auth/access-token'),
    );
    expect(disabledByConfig.status).toBe(404);
  });

  it('shares the safe default session JSON response across Next.js handlers without exposing tokens', async () => {
    const auth = createConfiguredAuth();
    const session = createSessionWithTokens();
    mockStore(session);

    const response = await auth.handleAuth()(
      new Request('https://app.example.com/auth/session'),
    );

    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    await expect(response.json()).resolves.toEqual({
      user: session.user,
      issuedAt: session.issuedAt,
      updatedAt: session.updatedAt,
      expiresAt: session.expiresAt,
    });

    mockStore(undefined);
    const missing = await auth.handleSession()(
      new Request('https://app.example.com/auth/session'),
    );
    expect(missing.status).toBe(401);
  });

  it('matches the public home page exactly and scopes public subtrees to path segments', async () => {
    const auth = createConfiguredAuth();
    const publicPaths = ['/', '/pricing', /^\/blog(\/.*)?$/];

    // Public: exact home page, exact subtree root, intended descendants, regex match
    for (const path of [
      '/',
      '/pricing',
      '/pricing/',
      '/pricing/pro',
      '/blog',
      '/blog/post-1',
    ]) {
      await expect(
        auth.proxy(new Request(`https://app.example.com${path}`), {
          publicPaths,
        }),
      ).resolves.toBeUndefined();
    }
    expect(mocks.sessionStoreFactory).not.toHaveBeenCalled();

    // Protected: similarly named siblings and unrelated private pages MUST NOT match
    mockStore(undefined);
    for (const path of [
      '/pricing-admin',
      '/pricing2',
      '/dashboard',
      '/settings/billing',
    ]) {
      const response = await auth.proxy(
        new Request(`https://app.example.com${path}`),
        { publicPaths },
      );
      expect(response?.status).toBe(303);
      expect(response?.headers.get('location')).toBe(
        `https://app.example.com/auth/login?returnTo=${encodeURIComponent(path)}`,
      );
    }
  });

  it('lets auth and configured error routes pass through proxy', async () => {
    const auth = createAuth({
      secret: testSecret,
      issuerBaseURL: 'https://id.example.com',
      baseURL: 'https://app.example.com',
      clientId: 'client-id',
      clientSecret: 'client-secret',
      routes: {
        authorizationError: '/auth/denied',
        loginError: '/auth/login-error',
        callbackError: '/auth/callback-error',
      },
    });

    for (const path of [
      '/auth/login',
      '/auth/denied',
      '/auth/login-error',
      '/auth/callback-error',
    ]) {
      await expect(
        auth.proxy(new Request(`https://app.example.com${path}`)),
      ).resolves.toBeUndefined();
    }
    expect(mocks.sessionStoreFactory).not.toHaveBeenCalled();
  });

  it('redirects unauthenticated GET/HEAD proxy requests with 303 and private, no-store', async () => {
    const auth = createConfiguredAuth();
    mockStore(undefined);

    const response = await auth.proxy(
      new Request('https://app.example.com/dashboard?tab=home'),
    );

    expect(response?.status).toBe(303);
    expect(response?.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    expect(response?.headers.get('location')).toBe(
      'https://app.example.com/auth/login?returnTo=%2Fdashboard%3Ftab%3Dhome',
    );
  });

  it.each(['POST', 'PUT', 'PATCH', 'DELETE'])(
    'returns 401 for unauthenticated unsafe %s proxy requests without forwarding bodies',
    async (method) => {
      const auth = createConfiguredAuth();
      mockStore(undefined);

      const response = await auth.proxy(
        new Request('https://app.example.com/account/update', {
          method,
          body: 'password=secret',
        }),
      );

      expect(response?.status).toBe(401);
      expect(response?.headers.get('location')).toBeNull();
      expect(response?.headers.get('cache-control')).toBe(
        NO_STORE_CACHE_CONTROL,
      );
      await expect(response?.json()).resolves.toMatchObject({
        error: 'SessionNotFound',
      });
    },
  );

  it('supports custom proxy returnTo values', async () => {
    const auth = createConfiguredAuth();
    mockStore(undefined);

    const response = await auth.proxy(
      new Request('https://app.example.com/dashboard'),
      {
        returnTo: async () => '/after-login',
      },
    );

    expect(response?.status).toBe(303);
    expect(response?.headers.get('location')).toBe(
      'https://app.example.com/auth/login?returnTo=%2Fafter-login',
    );
  });

  it('touches authenticated proxy sessions and sets private, no-store cache headers', async () => {
    const auth = createConfiguredAuth();
    const store = mockStore(createSessionWithTokens());

    const response = await auth.proxy(
      new Request('https://app.example.com/dashboard'),
    );

    expect(response?.status).toBe(200);
    expect(response?.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    expect(store.get).toHaveBeenCalledTimes(1);
    expect(store.touch).toHaveBeenCalledTimes(1);
  });

  it('delegates getSession to the configured session store', async () => {
    const session = createSessionWithTokens();
    mockStore(session);
    const auth = createConfiguredAuth();

    await expect(auth.getSession()).resolves.toBe(session);
  });

  it('blocks percent-encoded path traversal and empty publicPaths entries in proxy', async () => {
    mockStore(undefined);
    const auth = createConfiguredAuth();

    for (const traversal of [
      '/pricing/%2e%2e/admin',
      '/pricing/..%2fadmin',
      '/pricing/%5c..%5cadmin',
      '/pricing/%E0%A4%A',
    ]) {
      const response = await auth.proxy(
        new Request(`https://app.example.com${traversal}`),
        { publicPaths: ['/pricing'] },
      );
      expect(response?.status).toBe(303);
    }

    const rootWithEmptyPublicPath = await auth.proxy(
      new Request('https://app.example.com/'),
      { publicPaths: ['', '///'] },
    );
    expect(rootWithEmptyPublicPath?.status).toBe(303);
  });
});

function createConfiguredAuth() {
  return createAuth({
    secret: testSecret,
    issuerBaseURL: 'https://id.example.com',
    baseURL: 'https://app.example.com',
    clientId: 'client-id',
    clientSecret: 'client-secret',
  });
}

function mockStore(session: Session | undefined) {
  const store = {
    get: vi.fn().mockResolvedValue(session),
    set: vi.fn(),
    delete: vi.fn(),
    touch: vi.fn().mockResolvedValue(session),
  };
  mocks.sessionStoreFactory.mockReturnValue(store);
  return store;
}

function createSessionWithTokens() {
  const now = epoch();

  return new Session({
    user: { tnt: 'tenant', sub: 'user_123' },
    issuedAt: now,
    updatedAt: now,
    expiresAt: now + 3600,
    authorization: {
      accessToken: 'secret-access-token',
      refreshToken: 'secret-refresh-token',
      expiresAt: now + 600,
    },
    authentication: {
      idToken: 'secret-id-token',
    },
    sid: 'sid-1',
  });
}
