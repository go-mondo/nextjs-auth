import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NO_STORE_CACHE_CONTROL } from '../http/url';
import { createTestConfig } from '../test-utils';

const mocks = vi.hoisted(() => ({
  buildAuthorizationUrl: vi.fn(),
  calculatePKCECodeChallenge: vi.fn(),
  cookieFactory: vi.fn(),
  discoverOIDC: vi.fn(),
  randomNonce: vi.fn(),
  randomPKCECodeVerifier: vi.fn(),
  randomState: vi.fn(),
  transactionStoreFactory: vi.fn(),
}));

vi.mock('../transactions/store', () => ({
  transactionStoreFactory: mocks.transactionStoreFactory,
}));

vi.mock('../oauth/oidc', () => ({
  discoverOIDC: mocks.discoverOIDC,
}));

vi.mock('openid-client', () => ({
  buildAuthorizationUrl: mocks.buildAuthorizationUrl,
  calculatePKCECodeChallenge: mocks.calculatePKCECodeChallenge,
  randomNonce: mocks.randomNonce,
  randomPKCECodeVerifier: mocks.randomPKCECodeVerifier,
  randomState: mocks.randomState,
}));

const { loginHandlerFactory } = await import('./login');
const originalAudience = process.env.MONDO_AUDIENCE;

describe('loginHandlerFactory', () => {
  beforeEach(() => {
    delete process.env.MONDO_AUDIENCE;
    vi.clearAllMocks();
    mocks.cookieFactory.mockResolvedValue({ get: vi.fn(), set: vi.fn() });
    mocks.discoverOIDC.mockResolvedValue({ issuer: 'https://id.example.com' });
    mocks.randomNonce.mockReturnValue('nonce');
    mocks.randomState.mockReturnValue('state');
    mocks.randomPKCECodeVerifier.mockReturnValue('verifier');
    mocks.calculatePKCECodeChallenge.mockResolvedValue('challenge');
    mocks.buildAuthorizationUrl.mockReturnValue(
      new URL('https://id.example.com/authorize?state=state'),
    );
  });

  afterEach(() => {
    if (originalAudience === undefined) {
      delete process.env.MONDO_AUDIENCE;
    } else {
      process.env.MONDO_AUDIENCE = originalAudience;
    }
  });

  it('rejects non-GET methods with 405 so form bodies are never forwarded', async () => {
    const response = await handler()(
      new Request('https://app.example.com/auth/login', {
        method: 'POST',
        body: 'secret=form-data',
      }),
    );

    expect(response.status).toBe(405);
    expect(response.headers.get('allow')).toBe('GET');
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    expect(mocks.discoverOIDC).not.toHaveBeenCalled();
  });

  it('stores transaction state and redirects with 303 on configured trusted preview hosts', async () => {
    const transactionStore = { save: vi.fn() };
    mocks.transactionStoreFactory.mockReturnValue(transactionStore);

    const response = await handler(
      {
        authorization: {
          max_age: 300,
          scope: 'openid email',
        },
        returnTo: '/profile',
      },
      { trustedHosts: ['preview.example.com'] },
    )(new Request('https://preview.example.com/auth/login'));

    expect(mocks.cookieFactory).toHaveBeenCalledWith();
    expect(transactionStore.save).toHaveBeenCalledWith({
      code_verifier: 'verifier',
      max_age: 300,
      nonce: 'nonce',
      response_mode: 'query',
      return_to: '/profile',
      state: 'state',
    });
    expect(mocks.buildAuthorizationUrl).toHaveBeenCalledWith(
      { issuer: 'https://id.example.com' },
      expect.objectContaining({
        code_challenge: 'challenge',
        code_challenge_method: 'S256',
        nonce: 'nonce',
        redirect_uri: 'https://preview.example.com/auth/callback',
        response_type: 'code',
        scope: 'openid email',
        state: 'state',
      }),
    );
    expect(response.status).toBe(303);
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    expect(response.headers.get('location')).toBe(
      'https://id.example.com/authorize?state=state',
    );
  });

  it('preserves explicit max_age: 0 in transaction state and authorization URL', async () => {
    const transactionStore = { save: vi.fn() };
    mocks.transactionStoreFactory.mockReturnValue(transactionStore);

    await handler({ authorization: { max_age: 0 } })(
      new Request('https://app.example.com/auth/login'),
    );

    expect(transactionStore.save).toHaveBeenCalledWith(
      expect.objectContaining({ max_age: 0 }),
    );
    expect(mocks.buildAuthorizationUrl).toHaveBeenCalledWith(
      { issuer: 'https://id.example.com' },
      expect.objectContaining({ max_age: '0' }),
    );
  });

  it('rejects login requests for untrusted hosts', async () => {
    await expect(
      handler()(new Request('https://evil.example.com/auth/login')),
    ).rejects.toMatchObject({
      code: 'ERR_LOGIN_HANDLER_FAILURE',
      status: 400,
    });
  });

  it('omits unset audience from the authorization URL parameters', async () => {
    const transactionStore = { save: vi.fn() };
    mocks.transactionStoreFactory.mockReturnValue(transactionStore);

    await handler(undefined, { trustedHosts: ['*.example.com'] })(
      new Request('https://preview.example.com/auth/login'),
    );

    expect(mocks.buildAuthorizationUrl).toHaveBeenCalled();
    const buildAuthorizationUrlCall = mocks.buildAuthorizationUrl.mock.calls[0];
    if (!buildAuthorizationUrlCall) {
      throw new Error('Expected buildAuthorizationUrl to be called.');
    }

    expect(buildAuthorizationUrlCall[1]).not.toHaveProperty('audience');
  });

  it('uses safe returnTo query values', async () => {
    const transactionStore = { save: vi.fn() };
    mocks.transactionStoreFactory.mockReturnValue(transactionStore);

    await handler()(
      new Request('https://app.example.com/auth/login?returnTo=/settings'),
    );

    expect(transactionStore.save).toHaveBeenCalledWith(
      expect.objectContaining({
        return_to: 'https://app.example.com/settings',
      }),
    );
  });

  it('ignores unsafe returnTo query values', async () => {
    const transactionStore = { save: vi.fn() };
    mocks.transactionStoreFactory.mockReturnValue(transactionStore);

    await handler()(
      new Request(
        'https://app.example.com/auth/login?returnTo=https://evil.example.com',
      ),
    );

    expect(transactionStore.save).toHaveBeenCalledWith(
      expect.objectContaining({
        return_to: 'https://app.example.com',
      }),
    );
  });

  it('redirects login handler failures to the configured error route with 303', async () => {
    const transactionStore = { save: vi.fn() };
    mocks.transactionStoreFactory.mockReturnValue(transactionStore);
    mocks.discoverOIDC.mockRejectedValue(new Error('Invalid audience.'));

    const response = await handler(undefined, {
      routes: { loginError: '/auth/login-problem' },
    })(new Request('https://app.example.com/auth/login'));

    expect(response.status).toBe(303);
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    expect(response.headers.get('location')).toBe(
      'https://app.example.com/auth/login-problem?error=login_error',
    );
    expect(transactionStore.save).not.toHaveBeenCalled();
  });

  it('does not save or evict transaction cookies when building the authorization URL fails', async () => {
    const transactionStore = { save: vi.fn() };
    mocks.transactionStoreFactory.mockReturnValue(transactionStore);
    mocks.buildAuthorizationUrl.mockImplementation(() => {
      throw new Error('Missing authorization_endpoint');
    });

    await expect(
      handler()(new Request('https://app.example.com/auth/login')),
    ).rejects.toMatchObject({
      code: 'ERR_LOGIN_HANDLER_FAILURE',
    });
    expect(transactionStore.save).not.toHaveBeenCalled();
  });
});

function handler(
  options?: Parameters<ReturnType<typeof loginHandlerFactory>>[0],
  config?: Parameters<typeof createTestConfig>[0],
) {
  return loginHandlerFactory({
    cookies: mocks.cookieFactory,
    config: createTestConfig(config),
  })(options);
}
