import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AccessTokenErrorCode } from '../errors/access-token';
import { Session } from '../session/model';
import {
  computeOverlayBinding,
  forgetOverlay,
} from '../session/stores/overlay-state';
import { epoch } from '../session/utils';
import { createTestConfig } from '../test-utils';

const mocks = vi.hoisted(() => {
  class ResponseBodyError extends Error {
    public readonly error: string;

    constructor(error: string) {
      super(error);
      this.error = error;
    }
  }

  return {
    discoverOIDC: vi.fn(),
    refreshTokenGrant: vi.fn(),
    ResponseBodyError,
    sessionStoreFactory: vi.fn(),
  };
});

vi.mock('./oidc', () => ({
  discoverOIDC: mocks.discoverOIDC,
}));

vi.mock('../session/stores/stateless-store', () => ({
  sessionStoreFactory: mocks.sessionStoreFactory,
}));

vi.mock('openid-client', () => ({
  refreshTokenGrant: mocks.refreshTokenGrant,
  ResponseBodyError: mocks.ResponseBodyError,
}));

const { getAccessTokenFactory } = await import('./access-token');

describe('getAccessTokenFactory', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.discoverOIDC.mockResolvedValue({ issuer: 'https://id.example.com' });
  });

  it('requires an authenticated session', async () => {
    mockStore(undefined);

    await expect(getToken()).rejects.toMatchObject({
      code: AccessTokenErrorCode.MISSING_SESSION,
    });
  });

  it('requires an access token in the session', async () => {
    mockStore(createSession({ authorization: undefined }));

    await expect(getToken()).rejects.toMatchObject({
      code: AccessTokenErrorCode.MISSING_ACCESS_TOKEN,
    });
  });

  it('returns a valid token without refreshing', async () => {
    const store = mockStore(
      createSession({
        authorization: {
          accessToken: 'current-token',
          expiresAt: epoch() + 3600,
          scope: 'openid email profile',
          type: 'Bearer',
          refreshToken: 'refresh-token',
        },
      }),
    );

    await expect(
      getToken({ scopes: ['email', 'profile'] }),
    ).resolves.toMatchObject({
      accessToken: 'current-token',
      scope: 'openid email profile',
      type: 'Bearer',
    });
    expect(mocks.refreshTokenGrant).not.toHaveBeenCalled();
    expect(store.set).not.toHaveBeenCalled();
  });

  it('fails expired tokens that cannot be refreshed', async () => {
    mockStore(
      createSession({
        authorization: {
          accessToken: 'expired-token',
          expiresAt: epoch() - 1,
        },
      }),
    );

    await expect(getToken()).rejects.toMatchObject({
      code: AccessTokenErrorCode.EXPIRED_ACCESS_TOKEN,
    });
  });

  it('fails tokens missing requested scopes when refresh is unavailable', async () => {
    mockStore(
      createSession({
        authorization: {
          accessToken: 'limited-token',
          expiresAt: epoch() + 3600,
          scope: 'openid',
        },
      }),
    );

    await expect(getToken({ scopes: 'email' })).rejects.toMatchObject({
      code: AccessTokenErrorCode.INSUFFICIENT_SCOPE,
    });
  });

  it('refreshes expired tokens and persists the updated authorization', async () => {
    const session = createSession({
      authorization: {
        accessToken: 'expired-token',
        expiresAt: epoch() - 1,
        scope: 'openid',
        type: 'Bearer',
        refreshToken: 'refresh-token',
      },
    });
    const store = mockStore(session);
    mocks.refreshTokenGrant.mockResolvedValue({
      access_token: 'new-token',
      expires_in: 600,
      refresh_token: 'new-refresh-token',
      scope: 'openid email',
      token_type: 'Bearer',
    });

    await expect(getToken({ scopes: ['openid', 'email'] })).resolves.toEqual({
      accessToken: 'new-token',
      expiresAt: expect.any(Number),
      scope: 'openid email',
      type: 'Bearer',
    });

    expect(mocks.refreshTokenGrant).toHaveBeenCalledWith(
      { issuer: 'https://id.example.com' },
      'refresh-token',
      expect.any(URLSearchParams),
    );
    expect(mocks.refreshTokenGrant.mock.calls[0]?.[2].get('scope')).toBe(
      'openid email',
    );
    expect(store.set).toHaveBeenCalledWith(session);
    expect(session.authorization).toMatchObject({
      accessToken: 'new-token',
      refreshToken: 'new-refresh-token',
      scope: 'openid email',
    });
  });

  it('normalizes failed refresh responses', async () => {
    mockStore(
      createSession({
        authorization: {
          accessToken: 'expired-token',
          expiresAt: epoch() - 1,
          refreshToken: 'refresh-token',
        },
      }),
    );
    mocks.refreshTokenGrant.mockResolvedValue({});

    await expect(getToken()).rejects.toMatchObject({
      code: AccessTokenErrorCode.FAILED_REFRESH_GRANT,
    });
  });

  it('identifies refresh tokens rejected with invalid_grant', async () => {
    mockStore(
      createSession({
        authorization: {
          accessToken: 'expired-token',
          expiresAt: epoch() - 1,
          refreshToken: 'refresh-token',
        },
      }),
    );
    mocks.refreshTokenGrant.mockRejectedValue(
      new mocks.ResponseBodyError('invalid_grant'),
    );

    await expect(getToken()).rejects.toMatchObject({
      code: AccessTokenErrorCode.INVALID_REFRESH_TOKEN,
    });
  });

  it('identifies resources rejected with invalid_target', async () => {
    mockStore(createSession());
    mocks.refreshTokenGrant.mockRejectedValue(
      new mocks.ResponseBodyError('invalid_target'),
    );

    await expect(getToken({ resource: RESOURCE })).rejects.toMatchObject({
      code: AccessTokenErrorCode.INVALID_TARGET,
    });
  });

  it('still reports other refresh errors as failed grants', async () => {
    mockStore(createSession());
    mocks.refreshTokenGrant.mockRejectedValue(
      new mocks.ResponseBodyError('server_error'),
    );

    await expect(getToken({ resource: RESOURCE })).rejects.toMatchObject({
      code: AccessTokenErrorCode.FAILED_REFRESH_GRANT,
    });
  });

  describe('with a resource', () => {
    it('refreshes even when the stored token is valid and has the requested scopes', async () => {
      mockStore(createSession());
      mocks.refreshTokenGrant.mockResolvedValue({
        access_token: 'resource-token',
        expires_in: 600,
      });

      await expect(
        getToken({ resource: RESOURCE, scopes: ['email'] }),
      ).resolves.toMatchObject({ accessToken: 'resource-token' });
      expect(mocks.refreshTokenGrant).toHaveBeenCalledTimes(1);
    });

    it('sends the resource and scope to the token endpoint', async () => {
      mockStore(createSession());
      mocks.refreshTokenGrant.mockResolvedValue({
        access_token: 'resource-token',
      });

      await getToken({ resource: RESOURCE, scopes: ['openid', 'email'] });

      const params = mocks.refreshTokenGrant.mock.calls[0]?.[2];
      expect(params).toBeInstanceOf(URLSearchParams);
      expect(params.getAll('resource')).toEqual([RESOURCE]);
      expect(params.get('scope')).toBe('openid email');
    });

    it('sends the resource without a scope when none is requested', async () => {
      mockStore(createSession());
      mocks.refreshTokenGrant.mockResolvedValue({
        access_token: 'resource-token',
      });

      await getToken({ resource: RESOURCE });

      const params = mocks.refreshTokenGrant.mock.calls[0]?.[2];
      expect(params.get('resource')).toBe(RESOURCE);
      expect(params.has('scope')).toBe(false);
    });

    it('returns the new token without storing it in the session', async () => {
      const session = createSession();
      const original = { ...session.authorization };
      const store = mockStore(session);
      mocks.refreshTokenGrant.mockResolvedValue({
        access_token: 'resource-token',
        expires_in: 600,
        scope: 'openid email',
        token_type: 'Bearer',
      });

      await expect(getToken({ resource: RESOURCE })).resolves.toEqual({
        accessToken: 'resource-token',
        expiresAt: expect.any(Number),
        resource: RESOURCE,
        scope: 'openid email',
        type: 'Bearer',
      });
      expect(session.authorization).toEqual(original);
      expect(store.set).not.toHaveBeenCalled();
    });

    it('persists a rotated refresh token and nothing else', async () => {
      const session = createSession();
      const original = { ...session.authorization };
      const store = mockStore(session);
      mocks.refreshTokenGrant.mockResolvedValue({
        access_token: 'resource-token',
        expires_in: 600,
        refresh_token: 'rotated-refresh-token',
        scope: 'openid email workspace',
      });

      await getToken({ resource: RESOURCE });

      expect(store.set).toHaveBeenCalledWith(session);
      expect(session.authorization).toEqual({
        ...original,
        refreshToken: 'rotated-refresh-token',
      });
    });

    it('uses a short default lifetime when the server omits expires_in', async () => {
      mockStore(
        createSession({
          authorization: {
            accessToken: 'expired-sign-in-token',
            expiresAt: epoch() - 600,
            refreshToken: 'refresh-token',
          },
        }),
      );
      mocks.refreshTokenGrant.mockResolvedValue({
        access_token: 'resource-token',
      });

      const token = await getToken({ resource: RESOURCE });

      expect(token.expiresAt).toBeGreaterThanOrEqual(epoch() + 299);
      expect(token.expiresAt).toBeLessThanOrEqual(epoch() + 300);
    });

    it('queues concurrent refreshes so a rotated refresh token is reused', async () => {
      const resourceB = 'https://api.example.com/workspaces/tenant_456';
      const stores = [mockStore(createSession()), mockStore(createSession())];
      mocks.sessionStoreFactory
        .mockReturnValueOnce(stores[0])
        .mockReturnValueOnce(stores[1])
        .mockReturnValueOnce(stores[0])
        .mockReturnValueOnce(stores[1]);
      mocks.refreshTokenGrant
        .mockResolvedValueOnce({
          access_token: 'token-a',
          refresh_token: 'refresh-token-2',
        })
        .mockResolvedValueOnce({
          access_token: 'token-b',
          refresh_token: 'refresh-token-3',
        });
      const getter = getAccessTokenFactory({
        config: createTestConfig(),
        cookies: vi.fn(),
      });

      const tokens = await Promise.all([
        getter({ resource: RESOURCE }),
        getter({ resource: resourceB }),
      ]);

      expect(tokens.map((token) => token.accessToken)).toEqual([
        'token-a',
        'token-b',
      ]);
      expect(mocks.refreshTokenGrant.mock.calls.map((call) => call[1])).toEqual(
        ['refresh-token', 'refresh-token-2'],
      );
      expect(stores[1]?.set).toHaveBeenCalledWith(
        expect.objectContaining({
          authorization: expect.objectContaining({
            refreshToken: 'refresh-token-3',
          }),
        }),
      );
    });

    it('reports a failed session update separately from the grant', async () => {
      const store = mockStore(createSession());
      store.set.mockRejectedValue(new Error('Cookies are read-only'));
      mocks.refreshTokenGrant.mockResolvedValue({
        access_token: 'resource-token',
        refresh_token: 'rotated-refresh-token',
      });

      await expect(getToken({ resource: RESOURCE })).rejects.toMatchObject({
        code: AccessTokenErrorCode.FAILED_SESSION_UPDATE,
      });
    });

    it('requires a refresh token', async () => {
      mockStore(
        createSession({
          authorization: {
            accessToken: 'current-token',
            expiresAt: epoch() + 3600,
          },
        }),
      );

      await expect(getToken({ resource: RESOURCE })).rejects.toMatchObject({
        code: AccessTokenErrorCode.MISSING_REFRESH_TOKEN,
      });
      expect(mocks.refreshTokenGrant).not.toHaveBeenCalled();
    });

    it('rejects resource refresh when returned scopes are insufficient while persisting rotated refresh token', async () => {
      const session = createSession();
      const store = mockStore(session);
      mocks.refreshTokenGrant.mockResolvedValue({
        access_token: 'under-scoped-resource-token',
        expires_in: 600,
        refresh_token: 'rotated-after-scope-denial',
        scope: 'openid',
      });

      await expect(
        getToken({ resource: RESOURCE, scopes: ['openid', 'admin:write'] }),
      ).rejects.toMatchObject({
        code: AccessTokenErrorCode.INSUFFICIENT_SCOPE,
      });

      expect(store.set).toHaveBeenCalledWith(session);
      expect(session.authorization?.refreshToken).toBe(
        'rotated-after-scope-denial',
      );
      expect(session.authorization?.accessToken).toBe('access-token');
    });
  });

  it('checks required scopes after a standard refresh while preserving refresh-token rotation', async () => {
    const session = createSession({
      authorization: {
        accessToken: 'expired-token',
        expiresAt: epoch() - 10,
        scope: 'openid',
        refreshToken: 'refresh-1',
      },
    });
    const store = mockStore(session);
    mocks.refreshTokenGrant.mockResolvedValue({
      access_token: 'refreshed-but-under-scoped',
      expires_in: 600,
      refresh_token: 'refresh-2',
      scope: 'openid',
    });

    await expect(
      getToken({ scopes: ['openid', 'billing:write'] }),
    ).rejects.toMatchObject({
      code: AccessTokenErrorCode.INSUFFICIENT_SCOPE,
    });

    expect(store.set).toHaveBeenCalledWith(session);
    expect(session.authorization?.refreshToken).toBe('refresh-2');
    expect(session.authorization?.accessToken).toBe('expired-token');
  });

  it('rejects already-expired and invalid-lifetime refresh results (ordinary and resource) while preserving refresh-token rotation', async () => {
    // 1. Stored session with NaN expiresAt triggers a refresh; invalid expires_in from provider is rejected.
    const badLifetimeSession = createSession({
      authorization: {
        accessToken: 'bad-lifetime-token',
        expiresAt: Number.NaN,
        scope: 'openid',
        refreshToken: 'refresh-1',
      },
    });
    const store1 = mockStore(badLifetimeSession);
    mocks.refreshTokenGrant.mockResolvedValueOnce({
      access_token: 'invalid-expiry-token',
      expires_in: 'invalid-number',
      refresh_token: 'refresh-2',
      scope: 'openid',
    });

    await expect(getToken()).rejects.toMatchObject({
      code: AccessTokenErrorCode.FAILED_REFRESH_GRANT,
    });
    expect(store1.set).toHaveBeenCalledWith(badLifetimeSession);
    expect(badLifetimeSession.authorization?.refreshToken).toBe('refresh-2');
    expect(badLifetimeSession.authorization?.accessToken).toBe(
      'bad-lifetime-token',
    );

    // 2. Forced ordinary refresh returning expires_in: 0 rejects and does NOT overwrite a valid sign-in token.
    const validSession = createSession({
      authorization: {
        accessToken: 'still-valid-sign-in-token',
        expiresAt: epoch() + 1800,
        scope: 'openid email',
        refreshToken: 'refresh-a',
      },
    });
    const store2 = mockStore(validSession);
    mocks.refreshTokenGrant.mockResolvedValueOnce({
      access_token: 'expired-on-arrival',
      expires_in: 0,
      refresh_token: 'refresh-b',
      scope: 'openid email',
    });

    await expect(getToken({ refresh: true })).rejects.toMatchObject({
      code: AccessTokenErrorCode.FAILED_REFRESH_GRANT,
    });
    expect(store2.set).toHaveBeenCalledWith(validSession);
    expect(validSession.authorization?.accessToken).toBe(
      'still-valid-sign-in-token',
    );
    expect(validSession.authorization?.refreshToken).toBe('refresh-b');

    // 3. Resource grant returning expires_in: 0 rejects while preserving rotated refresh token.
    const resourceSession = createSession();
    const store3 = mockStore(resourceSession);
    mocks.refreshTokenGrant.mockResolvedValueOnce({
      access_token: 'expired-resource-token',
      expires_in: 0,
      refresh_token: 'refresh-resource-rotated',
    });

    await expect(getToken({ resource: RESOURCE })).rejects.toMatchObject({
      code: AccessTokenErrorCode.FAILED_REFRESH_GRANT,
    });
    expect(store3.set).toHaveBeenCalledWith(resourceSession);
    expect(resourceSession.authorization?.refreshToken).toBe(
      'refresh-resource-rotated',
    );
  });

  it('rejects getAccessToken when the session overlay was tombstoned by logout', async () => {
    const config = createTestConfig();
    const session = createSession({ sid: 'tombstoned-sid' });
    mockStore(session);
    forgetOverlay(
      config,
      computeOverlayBinding(config, 'Refresh', 'tombstoned-sid'),
    );

    await expect(
      getAccessTokenFactory({ config, cookies: vi.fn() })(),
    ).rejects.toMatchObject({
      code: AccessTokenErrorCode.MISSING_SESSION,
    });
  });

  it('preserves authorization.scope on empty scopes options and uses default config scope as baseline for narrowed refresh', async () => {
    // 1. Empty string / empty array scopes must NOT clobber authorization.scope when IdP omits scope.
    const s1 = createSession({
      authorization: {
        accessToken: 'initial-token',
        expiresAt: epoch() + 3600,
        scope: 'openid profile email',
        refreshToken: 'rt-empty-1',
      },
    });
    mockStore(s1);
    mocks.refreshTokenGrant.mockResolvedValueOnce({
      access_token: 'refreshed-empty-scopes',
      expires_in: 3600,
      refresh_token: 'rt-empty-2',
    });

    const res1 = await getToken({ scopes: '', refresh: true });
    expect(res1.scope).toBe('openid profile email');
    expect(s1.authorization?.scope).toBe('openid profile email');

    // 2. When initial login omitted authorization.scope, narrowed refresh must NOT overwrite cached token.
    const s2 = createSession({
      authorization: {
        accessToken: 'full-default-token',
        expiresAt: epoch() + 3600,
        scope: undefined,
        refreshToken: 'rt-narrow-1',
      },
    });
    const store2 = mockStore(s2);
    mocks.refreshTokenGrant.mockResolvedValueOnce({
      access_token: 'narrow-token',
      expires_in: 3600,
      scope: 'openid',
      refresh_token: 'rt-narrow-2',
    });

    const res2 = await getToken({ scopes: ['openid'], refresh: true });
    expect(res2.accessToken).toBe('narrow-token');
    expect(res2.scope).toBe('openid');
    // Cached session token stays full-default-token while rotated refresh token is persisted.
    expect(store2.set).toHaveBeenCalledWith(s2);
    expect(s2.authorization?.accessToken).toBe('full-default-token');
    expect(s2.authorization?.refreshToken).toBe('rt-narrow-2');
  });

  it('keeps narrowed-scope protection active after a large-token rotation-only overlay (empty accessToken)', async () => {
    const session = createSession({
      authorization: {
        accessToken: '',
        expiresAt: 0,
        scope: undefined,
        refreshToken: 'rt-large-1',
      },
    });
    const store = mockStore(session);
    mocks.refreshTokenGrant.mockResolvedValueOnce({
      access_token: 'narrowed-openid-only',
      expires_in: 3600,
      scope: 'openid',
      refresh_token: 'rt-large-2',
    });

    const res = await getToken({ scopes: 'openid' });
    expect(res.accessToken).toBe('narrowed-openid-only');
    expect(res.scope).toBe('openid');
    // Must persist only the rotated refresh token, leaving accessToken empty so unscoped calls still refresh.
    expect(store.set).toHaveBeenCalledWith(session);
    expect(session.authorization?.accessToken).toBe('');
    expect(session.authorization?.expiresAt).toBe(0);
    expect(session.authorization?.refreshToken).toBe('rt-large-2');
  });

  it('invalidates the refresh lineage on invalid_grant so queued concurrent callers fail fast without hitting the IdP again', async () => {
    const config = createTestConfig();
    const session = createSession({
      authorization: {
        accessToken: 'expired-token',
        expiresAt: epoch() - 10,
        scope: 'openid email',
        refreshToken: 'rt-spent-on-other-worker',
      },
    });
    mockStore(session);

    let rejectGrant!: (err: Error) => void;
    mocks.refreshTokenGrant.mockImplementationOnce(
      () =>
        new Promise((_resolve, reject) => {
          rejectGrant = reject;
        }),
    );

    const getAccessToken = getAccessTokenFactory({ config, cookies: vi.fn() });
    const req1 = getAccessToken();
    const req2 = getAccessToken();
    const req3 = getAccessToken();

    await vi.waitFor(() => {
      expect(mocks.refreshTokenGrant).toHaveBeenCalledTimes(1);
    });

    rejectGrant(new mocks.ResponseBodyError('invalid_grant'));

    const results = await Promise.allSettled([req1, req2, req3]);
    for (const outcome of results) {
      expect(outcome.status).toBe('rejected');
      if (outcome.status === 'rejected') {
        expect(outcome.reason).toMatchObject({
          code: AccessTokenErrorCode.INVALID_REFRESH_TOKEN,
        });
      }
    }
    expect(mocks.refreshTokenGrant).toHaveBeenCalledTimes(1);
  });

  it('does not invalidate the session refresh lineage when invalid_grant occurs on a resource- or scope-specific refresh', async () => {
    const config = createTestConfig();
    const session = createSession({
      authorization: {
        accessToken: 'expired-token',
        expiresAt: epoch() - 10,
        scope: 'openid email',
        refreshToken: 'rt-healthy-default',
      },
    });
    mockStore(session);

    const getAccessToken = getAccessTokenFactory({ config, cookies: vi.fn() });

    // 1. Resource-specific invalid_grant fails that call without poisoning the default lineage.
    mocks.refreshTokenGrant.mockRejectedValueOnce(
      new mocks.ResponseBodyError('invalid_grant'),
    );
    await expect(getAccessToken({ resource: RESOURCE })).rejects.toMatchObject({
      code: AccessTokenErrorCode.INVALID_REFRESH_TOKEN,
    });

    // 2. Scope-specific invalid_grant also does not poison the default lineage.
    mocks.refreshTokenGrant.mockRejectedValueOnce(
      new mocks.ResponseBodyError('invalid_grant'),
    );
    await expect(
      getAccessToken({ scopes: 'admin:write' }),
    ).rejects.toMatchObject({
      code: AccessTokenErrorCode.INVALID_REFRESH_TOKEN,
    });

    // 3. Subsequent default refresh on the exact same config and refresh token succeeds!
    mocks.refreshTokenGrant.mockResolvedValueOnce({
      access_token: 'healthy-default-token',
      expires_in: 3600,
      scope: 'openid email',
      refresh_token: 'rt-healthy-default-2',
    });
    await expect(getAccessToken()).resolves.toMatchObject({
      accessToken: 'healthy-default-token',
    });
  });
});

const RESOURCE = 'https://api.example.com/workspaces/tenant_123';

function getToken(
  options?: Parameters<ReturnType<typeof getAccessTokenFactory>>[0],
) {
  return getAccessTokenFactory({
    config: createTestConfig(),
    cookies: vi.fn(),
  })(options);
}

function mockStore(session: Session | undefined) {
  const store = {
    get: vi.fn().mockResolvedValue(session),
    set: vi.fn().mockResolvedValue(undefined),
    delete: vi.fn(),
    touch: vi.fn(),
  };
  mocks.sessionStoreFactory.mockReturnValue(store);
  return store;
}

function createSession(
  overrides: Partial<ConstructorParameters<typeof Session>[0]> = {},
) {
  const now = epoch();

  return new Session({
    user: { tnt: 'tenant', sub: 'user_123' },
    issuedAt: now,
    updatedAt: now,
    expiresAt: now + 3600,
    authorization: {
      accessToken: 'access-token',
      expiresAt: now + 3600,
      scope: 'openid email',
      type: 'Bearer',
      refreshToken: 'refresh-token',
    },
    ...overrides,
  });
}
