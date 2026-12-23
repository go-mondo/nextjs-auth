import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AccessTokenError, AccessTokenErrorCode } from '../errors/access-token';
import { ConfigError } from '../errors/config';
import { NO_STORE_CACHE_CONTROL } from '../http/url';
import { createTestConfig } from '../test-utils';

const mocks = vi.hoisted(() => ({
  getAccessToken: vi.fn(),
}));

vi.mock('../oauth/access-token', () => ({
  getAccessTokenFactory: () => mocks.getAccessToken,
}));

const { accessTokenHandlerFactory } = await import('./access-token');

describe('accessTokenHandlerFactory', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('returns token JSON with private, no-store cache headers', async () => {
    mocks.getAccessToken.mockResolvedValue({
      accessToken: 'access-token',
      expiresAt: 123,
      scope: 'openid',
    });

    const response = await handler()(new Request('https://app.example.com'));

    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    await expect(response.json()).resolves.toEqual({
      accessToken: 'access-token',
      expiresAt: 123,
      scope: 'openid',
    });
  });

  it('rejects unsupported HTTP methods with 405', async () => {
    const response = await handler()(
      new Request('https://app.example.com', { method: 'DELETE' }),
    );

    expect(response.status).toBe(405);
    expect(response.headers.get('allow')).toBe('GET, POST');
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
  });

  it('rejects cross-origin POST requests with 403', async () => {
    const response = await handler()(
      new Request('https://app.example.com', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://evil.example.com',
        },
        body: JSON.stringify({ refresh: true }),
      }),
    );

    expect(response.status).toBe(403);
    expect(mocks.getAccessToken).not.toHaveBeenCalled();
  });

  it('supports response transforms and fails closed on empty projections', async () => {
    mocks.getAccessToken.mockResolvedValue({
      accessToken: 'access-token',
      expiresAt: 123,
    });

    const response = await handler({
      transform: (token) => ({ expiresAt: token.expiresAt }),
    })(new Request('https://app.example.com'));
    await expect(response.json()).resolves.toEqual({ expiresAt: 123 });

    for (const empty of [undefined, null, false, '', {}]) {
      const withheld = await handler({
        transform: () => empty,
      })(new Request('https://app.example.com'));
      expect(withheld.status).toBe(403);
      await expect(withheld.json()).resolves.toMatchObject({
        error: 'ERR_FORBIDDEN',
      });
    }
  });

  it('uses POST body options when returning an access token', async () => {
    mocks.getAccessToken.mockResolvedValue({
      accessToken: 'access-token',
      expiresAt: 123,
      scope: 'reports:read',
    });

    const response = await handler()(
      post({
        refresh: true,
        refreshBeforeExpiresIn: 120,
        scopes: ['reports:read'],
      }),
    );

    expect(mocks.getAccessToken).toHaveBeenCalledWith({
      refresh: true,
      refreshBeforeExpiresIn: 120,
      scopes: ['reports:read'],
    });
    await expect(response.json()).resolves.toEqual({
      accessToken: 'access-token',
      expiresAt: 123,
      scope: 'reports:read',
    });
  });

  it('accepts string scopes from POST body options', async () => {
    mocks.getAccessToken.mockResolvedValue({
      accessToken: 'access-token',
      expiresAt: 123,
      scope: 'reports:read',
    });

    await handler()(post({ scopes: 'reports:read' }));

    expect(mocks.getAccessToken).toHaveBeenCalledWith({
      scopes: 'reports:read',
    });
  });

  it('keeps static options when POST body omits overrides', async () => {
    mocks.getAccessToken.mockResolvedValue({
      accessToken: 'access-token',
      expiresAt: 123,
    });

    await handler({ refresh: true })(post({}));

    expect(mocks.getAccessToken).toHaveBeenCalledWith({
      refresh: true,
    });
  });

  it('passes a valid resource from the POST body', async () => {
    mocks.getAccessToken.mockResolvedValue({
      accessToken: 'access-token',
      expiresAt: 123,
      resource: RESOURCE,
    });

    const response = await handler()(post({ resource: RESOURCE }));

    expect(response.status).toBe(200);
    expect(mocks.getAccessToken).toHaveBeenCalledWith({ resource: RESOURCE });
  });

  it.each([
    'http://localhost:3000/workspaces/tenant_123',
    'http://127.0.0.1/workspaces/tenant_123',
    'http://[::1]:3000/workspaces/tenant_123',
  ])('allows http resources on loopback (%s)', async (resource) => {
    mocks.getAccessToken.mockResolvedValue({
      accessToken: 'access-token',
      expiresAt: 123,
    });

    const response = await handler()(post({ resource }));

    expect(response.status).toBe(200);
    expect(mocks.getAccessToken).toHaveBeenCalledWith({ resource });
  });

  it('uses a static resource option and prevents client override outside policy', async () => {
    mocks.getAccessToken.mockResolvedValue({
      accessToken: 'access-token',
      expiresAt: 123,
    });

    await handler({ resource: RESOURCE })(
      new Request('https://app.example.com'),
    );
    expect(mocks.getAccessToken).toHaveBeenCalledWith({ resource: RESOURCE });

    const other = 'https://api.example.com/workspaces/tenant_456';
    const refused = await handler({ resource: RESOURCE })(
      post({ resource: other }),
    );
    expect(refused.status).toBe(403);
    await expect(refused.json()).resolves.toMatchObject({
      error: AccessTokenErrorCode.INVALID_TARGET,
    });
  });

  it('enforces allowedResources and allowedScopes policies independently of request defaults', async () => {
    mocks.getAccessToken.mockResolvedValue({
      accessToken: 'access-token',
      expiresAt: 123,
    });
    const resourceA = 'https://api.example.com/workspaces/a';
    const resourceB = 'https://api.example.com/workspaces/b';
    const resourceEvil = 'https://evil-api.example.com/workspaces/c';

    const route = handler({
      resource: resourceA,
      allowedResources: [resourceA, resourceB],
      scopes: ['reports:read'],
      allowedScopes: ['reports:read', 'reports:export'],
    });

    const ok = await route(
      post({ resource: resourceB, scopes: ['reports:export'] }),
    );
    expect(ok.status).toBe(200);
    expect(mocks.getAccessToken).toHaveBeenCalledWith({
      resource: resourceB,
      scopes: ['reports:export'],
    });

    const badResource = await route(post({ resource: resourceEvil }));
    expect(badResource.status).toBe(403);
    await expect(badResource.json()).resolves.toMatchObject({
      error: AccessTokenErrorCode.INVALID_TARGET,
    });

    const badScope = await route(post({ scopes: ['admin:delete'] }));
    expect(badScope.status).toBe(403);
    await expect(badScope.json()).resolves.toMatchObject({
      error: AccessTokenErrorCode.INSUFFICIENT_SCOPE,
    });
  });

  it('rejects non-JSON content types, malformed JSON, oversized bodies, invalid scopes, and invalid refreshBeforeExpiresIn', async () => {
    const wrongContentType = await handler()(
      new Request('https://app.example.com', {
        method: 'POST',
        headers: { 'content-type': 'text/plain' },
        body: JSON.stringify({ refresh: true }),
      }),
    );
    expect(wrongContentType.status).toBe(400);

    const malformedJson = await handler()(
      new Request('https://app.example.com', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{not-json',
      }),
    );
    expect(malformedJson.status).toBe(400);

    const arrayBody = await handler()(post(['not-an-object']));
    expect(arrayBody.status).toBe(400);

    const oversized = await handler()(
      new Request('https://app.example.com', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ scopes: 'a'.repeat(20_000) }),
      }),
    );
    expect(oversized.status).toBe(400);

    const badTiming = await handler()(post({ refreshBeforeExpiresIn: -5 }));
    expect(badTiming.status).toBe(400);

    const badRefresh = await handler()(post({ refresh: 'yes' }));
    expect(badRefresh.status).toBe(400);

    const badScopeChars = await handler()(
      post({ scopes: ['valid', 'bad"scope'] }),
    );
    expect(badScopeChars.status).toBe(400);

    expect(mocks.getAccessToken).not.toHaveBeenCalled();
  });

  it.each([
    ['a non-string', 123],
    ['null', null],
    ['a relative URL', '/workspaces/tenant_123'],
    ['a non-https URL', 'http://api.example.com/workspaces/tenant_123'],
    ['a non-http scheme', 'urn:example:tenant_123'],
    ['a URL with a fragment', 'https://api.example.com/workspaces/t#x'],
    ['a URL with an empty fragment', 'https://api.example.com/workspaces/t#'],
    ['a URL with leading whitespace', ' https://api.example.com/workspaces/t'],
    ['a URL with an embedded tab', 'https://api.example.com/work\tspaces/t'],
    ['a URL without //', 'https:api.example.com/workspaces/t'],
    ['a URL with a control character', 'https://api.example.com/\u0001t'],
  ])('rejects %s resource with 400', async (_label, resource) => {
    const response = await handler({ resource: RESOURCE })(post({ resource }));

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      error: AccessTokenErrorCode.INVALID_REQUEST,
    });
    expect(mocks.getAccessToken).not.toHaveBeenCalled();
  });

  it.each([
    'http://api.example.com/workspaces/tenant_123',
    'https://api.example.com/workspaces/tenant_123#x',
  ])('rejects an invalid static resource (%s)', (resource) => {
    expect(() => handler({ resource })).toThrow(ConfigError);
  });

  it.each([
    [AccessTokenErrorCode.MISSING_SESSION, 401],
    [AccessTokenErrorCode.INVALID_REFRESH_TOKEN, 401],
    [AccessTokenErrorCode.INSUFFICIENT_SCOPE, 403],
    [AccessTokenErrorCode.INVALID_TARGET, 403],
    [AccessTokenErrorCode.FAILED_REFRESH_GRANT, 502],
    [AccessTokenErrorCode.FAILED_SESSION_UPDATE, 500],
  ])(
    'maps %s to %i with sanitized public error_description',
    async (code, status) => {
      mocks.getAccessToken.mockRejectedValue(
        new AccessTokenError(
          code,
          'Token failed.',
          new Error('secret upstream refresh_token=super-secret'),
        ),
      );

      const response = await handler()(new Request('https://app.example.com'));

      expect(response.status).toBe(status);
      expect(response.headers.get('cache-control')).toBe(
        NO_STORE_CACHE_CONTROL,
      );
      await expect(response.json()).resolves.toEqual({
        error: code,
        error_description: 'Token failed.',
      });
    },
  );

  it('rethrows unexpected errors', async () => {
    mocks.getAccessToken.mockRejectedValue(new Error('boom'));

    await expect(
      handler()(new Request('https://app.example.com')),
    ).rejects.toThrow('boom');
  });

  it('enforces allowedScopes on GET and empty POST, validates static policy, preserves monotonic freshness, and blocks cross-site GET', async () => {
    // Factory rejects static scopes/resource outside allowlists.
    expect(() =>
      handler({
        scopes: ['admin:write'],
        allowedScopes: ['profile'],
      }),
    ).toThrow(ConfigError);
    expect(() =>
      handler({
        resource: 'https://evil.example.com/api',
        allowedResources: [RESOURCE],
      }),
    ).toThrow(ConfigError);

    // Over-scoped cached token is rejected on GET and POST {} when allowedScopes is set.
    mocks.getAccessToken.mockResolvedValue({
      accessToken: 'broad-token',
      expiresAt: 123,
      scope: 'openid profile admin:write',
    });
    const scopedRoute = handler({ allowedScopes: ['profile'] });
    expect(
      (await scopedRoute(new Request('https://app.example.com'))).status,
    ).toBe(403);
    expect((await scopedRoute(post({}))).status).toBe(403);

    // Unscoped token with no requested scopes checks config.authorization.scope (RFC 6749 §5.1).
    mocks.getAccessToken.mockResolvedValue({
      accessToken: 'omitted-scope-token',
      expiresAt: 123,
    });
    // Default config scope is 'openid profile email', which exceeds allowedScopes: ['profile'] -> 403.
    expect(
      (await scopedRoute(new Request('https://app.example.com'))).status,
    ).toBe(403);

    // When allowedScopes permits config.authorization.scope, an omitted token.scope succeeds with 200.
    const defaultAllowedRoute = handler({
      allowedScopes: ['openid', 'profile', 'email'],
    });
    expect(
      (await defaultAllowedRoute(new Request('https://app.example.com')))
        .status,
    ).toBe(200);

    // Static scopes + allowedScopes downscopes default GET requests automatically via refresh.
    mocks.getAccessToken
      .mockReset()
      .mockResolvedValueOnce({
        accessToken: 'broad-login-token',
        expiresAt: 123,
        scope: 'openid profile email reports:read',
      })
      .mockResolvedValueOnce({
        accessToken: 'narrowed-reports-token',
        expiresAt: 456,
        scope: 'reports:read',
      });
    const staticDownscopedRoute = handler({
      scopes: ['reports:read'],
      allowedScopes: ['reports:read'],
    });
    const downscopedRes = await staticDownscopedRoute(
      new Request('https://app.example.com/auth/access-token'),
    );
    expect(downscopedRes.status).toBe(200);
    await expect(downscopedRes.json()).resolves.toMatchObject({
      accessToken: 'narrowed-reports-token',
      scope: 'reports:read',
    });
    expect(mocks.getAccessToken).toHaveBeenNthCalledWith(2, {
      scopes: ['reports:read'],
      refresh: true,
    });

    // Token strictly within allowedScopes succeeds.
    mocks.getAccessToken.mockResolvedValue({
      accessToken: 'narrow-token',
      expiresAt: 123,
      scope: 'profile',
    });
    expect(
      (await scopedRoute(new Request('https://app.example.com'))).status,
    ).toBe(200);

    // Browser POST cannot weaken static freshness options.
    mocks.getAccessToken.mockClear();
    const freshRoute = handler({
      refresh: true,
      refreshBeforeExpiresIn: 300,
    });
    await freshRoute(post({ refresh: false, refreshBeforeExpiresIn: 0 }));
    expect(mocks.getAccessToken).toHaveBeenCalledWith({
      refresh: true,
      refreshBeforeExpiresIn: 300,
    });

    // GET rejects untrusted hosts and cross-site Fetch Metadata.
    expect(
      (
        await handler()(
          new Request('https://evil.example.com/auth/access-token'),
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await handler()(
          new Request('https://app.example.com/auth/access-token', {
            headers: { 'sec-fetch-site': 'cross-site' },
          }),
        )
      ).status,
    ).toBe(403);

    // GET rejects same-site without a trusted Origin and untrusted Origin headers.
    expect(
      (
        await handler()(
          new Request('https://app.example.com/auth/access-token', {
            headers: { 'sec-fetch-site': 'same-site' },
          }),
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await handler()(
          new Request('https://app.example.com/auth/access-token', {
            headers: { origin: 'https://evil.example.com' },
          }),
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await handler()(
          new Request('https://app.example.com/auth/access-token', {
            headers: {
              'sec-fetch-site': 'same-site',
              origin: 'https://app.example.com',
            },
          }),
        )
      ).status,
    ).toBe(200);

    // allowedResources: [] is rejected at configuration time, and omitting resource fails closed.
    expect(() => handler({ allowedResources: [] })).toThrow(ConfigError);
    const resourceScoped = handler({ allowedResources: [RESOURCE] });
    expect(
      (
        await resourceScoped(
          new Request('https://app.example.com/auth/access-token'),
        )
      ).status,
    ).toBe(403);
    expect((await resourceScoped(post({}))).status).toBe(403);

    // allowedScopes auto-refreshes an over-scoped cached token when scopes were requested.
    mocks.getAccessToken
      .mockReset()
      .mockResolvedValueOnce({
        accessToken: 'broad-cached',
        expiresAt: 123,
        scope: 'openid profile email',
      })
      .mockResolvedValueOnce({
        accessToken: 'narrowed-refreshed',
        expiresAt: 456,
        scope: 'profile',
      });
    const narrowedRes = await scopedRoute(post({ scopes: ['profile'] }));
    expect(narrowedRes.status).toBe(200);
    await expect(narrowedRes.json()).resolves.toMatchObject({
      accessToken: 'narrowed-refreshed',
      scope: 'profile',
    });
    expect(mocks.getAccessToken).toHaveBeenNthCalledWith(2, {
      scopes: ['profile'],
      refresh: true,
    });

    // If the forced refresh STILL returns disallowed scopes, fail closed with 403.
    mocks.getAccessToken
      .mockReset()
      .mockResolvedValueOnce({
        accessToken: 'broad-cached',
        expiresAt: 123,
        scope: 'openid profile email',
      })
      .mockResolvedValueOnce({
        accessToken: 'still-broad',
        expiresAt: 456,
        scope: 'openid profile email',
      });
    expect((await scopedRoute(post({ scopes: ['profile'] }))).status).toBe(403);

    // GET enforces allowlist on Sec-Fetch-Site, pins Origin on same-origin, and checks Referer fallback.
    const multiHostRoute = accessTokenHandlerFactory({
      cookies: vi.fn(),
      config: createTestConfig({ trustedHosts: ['preview.example.com'] }),
    })();
    for (const badGet of [
      new Request('https://app.example.com/auth/access-token', {
        headers: { 'sec-fetch-site': 'cross-site, same-origin' },
      }),
      new Request('https://app.example.com/auth/access-token', {
        headers: {
          'sec-fetch-site': 'same-origin',
          origin: 'https://preview.example.com',
        },
      }),
      new Request('https://app.example.com/auth/access-token', {
        headers: {
          'sec-fetch-site': 'none',
          origin: 'https://app.example.com',
        },
      }),
      new Request('https://app.example.com/auth/access-token', {
        headers: { referer: 'https://evil.example.com/attack' },
      }),
    ]) {
      expect((await multiHostRoute(badGet)).status).toBe(403);
    }

    // Scopes reject control characters / non-ASCII-SP whitespace and normalize ASCII spaces.
    for (const badScopes of [
      'reports:read\r\nreports:export',
      'reports:read\treports:export',
      'reports:read\u00a0reports:export',
      ['reports:read\nreports:export'],
    ]) {
      const res = await handler()(post({ scopes: badScopes }));
      expect(res.status).toBe(400);
    }

    mocks.getAccessToken.mockReset().mockResolvedValue({
      accessToken: 'norm-tok',
      expiresAt: 123,
      scope: 'openid profile',
    });
    expect(
      (await handler()(post({ scopes: '  openid   profile  ' }))).status,
    ).toBe(200);
    expect(mocks.getAccessToken).toHaveBeenCalledWith({
      scopes: 'openid profile',
    });
  });
});

const RESOURCE = 'https://api.example.com/workspaces/tenant_123';

function post(body: unknown) {
  return new Request('https://app.example.com', {
    body: JSON.stringify(body),
    headers: { 'content-type': 'application/json' },
    method: 'POST',
  });
}

function handler(
  options?: Parameters<ReturnType<typeof accessTokenHandlerFactory>>[0],
) {
  return accessTokenHandlerFactory({
    cookies: vi.fn(),
    config: createTestConfig(),
  })(options);
}
