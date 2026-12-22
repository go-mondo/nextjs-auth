import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NO_STORE_CACHE_CONTROL } from '../http/url';
import { Session } from '../session/model';
import { epoch } from '../session/utils';
import { createTestConfig } from '../test-utils';

const mocks = vi.hoisted(() => ({
  sessionStoreFactory: vi.fn(),
}));

vi.mock('../session/stores/stateless-store', () => ({
  sessionStoreFactory: mocks.sessionStoreFactory,
}));

const { sessionHandlerFactory } = await import('./session');

describe('sessionHandlerFactory', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('returns 405 for non-GET methods', async () => {
    const response = await handler()(
      new Request('https://app.example.com/auth/session', { method: 'POST' }),
    );

    expect(response.status).toBe(405);
    expect(response.headers.get('allow')).toBe('GET');
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
  });

  it('returns a 401 when no session exists', async () => {
    mockStore(undefined);

    const response = await handler()(new Request('https://app.example.com'));

    await expect(response.json()).resolves.toMatchObject({
      error: 'SessionNotFound',
    });
    expect(response.status).toBe(401);
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
  });

  it('returns only safe user fields and timestamps when access, refresh, and ID tokens are present', async () => {
    const session = createSession();
    const store = mockStore(session);

    const response = await handler()(new Request('https://app.example.com'));

    expect(store.touch).toHaveBeenCalledTimes(1);
    expect(store.get).not.toHaveBeenCalled();
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    await expect(response.json()).resolves.toEqual({
      user: session.user,
      issuedAt: session.issuedAt,
      updatedAt: session.updatedAt,
      expiresAt: session.expiresAt,
    });
  });

  it('can read without touching and transform the response', async () => {
    const store = mockStore(createSession());

    const response = await handler({
      touch: false,
      transform: (session) => ({ tenant: session?.user.tnt }),
    })(new Request('https://app.example.com'));

    expect(store.get).toHaveBeenCalledTimes(1);
    expect(store.touch).not.toHaveBeenCalled();
    await expect(response.json()).resolves.toEqual({ tenant: 'tenant' });
  });

  it.each([undefined, null, false, '', {}])(
    'fails closed with 403 when transform returns an empty projection (%j)',
    async (projection) => {
      mockStore(createSession());

      const response = await handler({
        transform: () => projection,
      })(new Request('https://app.example.com'));

      expect(response.status).toBe(403);
      expect(response.headers.get('cache-control')).toBe(
        NO_STORE_CACHE_CONTROL,
      );
    },
  );

  it('rejects untrusted hosts, cross-site/malformed Fetch Metadata, and untrusted Origin/Referer without touching the session', async () => {
    const store = mockStore(createSession());

    const rejectedRequests = [
      new Request('https://evil.example.com/auth/session'),
      new Request('https://app.example.com/auth/session', {
        headers: { 'sec-fetch-site': 'cross-site' },
      }),
      new Request('https://app.example.com/auth/session', {
        headers: { 'sec-fetch-site': 'cross-site, same-origin' },
      }),
      new Request('https://app.example.com/auth/session', {
        headers: { 'sec-fetch-site': 'same-site' },
      }),
      new Request('https://app.example.com/auth/session', {
        headers: {
          'sec-fetch-site': 'same-origin',
          origin: 'https://preview.example.com',
        },
      }),
      new Request('https://app.example.com/auth/session', {
        headers: {
          'sec-fetch-site': 'none',
          origin: 'https://app.example.com',
        },
      }),
      new Request('https://app.example.com/auth/session', {
        headers: { origin: 'https://evil.example.com' },
      }),
      new Request('https://app.example.com/auth/session', {
        headers: { referer: 'https://evil.example.com/page' },
      }),
    ];

    const route = sessionHandlerFactory({
      cookies: vi.fn(),
      config: createTestConfig({ trustedHosts: ['preview.example.com'] }),
    })();

    for (const req of rejectedRequests) {
      const res = await route(req);
      expect(res.status).toBe(403);
      expect(res.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    }

    expect(store.touch).not.toHaveBeenCalled();
    expect(store.get).not.toHaveBeenCalled();

    // Valid same-origin, direct navigation (`none` without Origin), and trusted same-site succeed.
    for (const req of [
      new Request('https://app.example.com/auth/session', {
        headers: { 'sec-fetch-site': 'same-origin' },
      }),
      new Request('https://app.example.com/auth/session', {
        headers: { 'sec-fetch-site': 'none' },
      }),
      new Request('https://app.example.com/auth/session', {
        headers: {
          'sec-fetch-site': 'same-site',
          origin: 'https://preview.example.com',
        },
      }),
    ]) {
      expect((await route(req)).status).toBe(200);
    }
  });
});

function handler(
  options?: Parameters<ReturnType<typeof sessionHandlerFactory>>[0],
) {
  return sessionHandlerFactory({
    cookies: vi.fn(),
    config: createTestConfig(),
  })(options);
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

function createSession() {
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
      scope: 'openid profile',
      type: 'Bearer',
    },
    authentication: {
      idToken: 'secret-id-token',
    },
    sid: 'internal-sid',
    extensions: { vendor_extra: 'secret' },
  });
}
