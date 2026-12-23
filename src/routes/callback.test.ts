import { once } from 'node:events';
import { createServer } from 'node:http';
import { text } from 'node:stream/consumers';
import { assert, beforeEach, describe, expect, it, vi } from 'vitest';
import { NO_STORE_CACHE_CONTROL } from '../http/url';
import { epoch } from '../session/utils';
import { createIdToken, createTestConfig } from '../test-utils';

const mocks = vi.hoisted(() => ({
  authorizationCodeGrant: vi.fn(),
  cookieFactory: vi.fn(),
  discoverOIDC: vi.fn(),
  fromTokenEndpointResponse: vi.fn(),
  sessionStoreFactory: vi.fn(),
  transactionStoreFactory: vi.fn(),
}));

vi.mock('../transactions/store', () => ({
  transactionStoreFactory: mocks.transactionStoreFactory,
}));

vi.mock('../session/stores/stateless-store', () => ({
  sessionStoreFactory: mocks.sessionStoreFactory,
}));

vi.mock('../session/model', async (load) => ({
  ...(await load<typeof import('../session/model')>()),
  fromTokenEndpointResponse: mocks.fromTokenEndpointResponse,
}));

vi.mock('../oauth/oidc', () => ({
  discoverOIDC: mocks.discoverOIDC,
}));

vi.mock('openid-client', () => ({
  authorizationCodeGrant: mocks.authorizationCodeGrant,
}));

const { callbackHandlerFactory } = await import('./callback');

function mockTx(transaction?: Record<string, unknown>) {
  return {
    consume: vi.fn(async (state: string) => {
      if (!transaction) return { status: 'missing' as const };
      if (transaction.state !== state) return { status: 'mismatch' as const };
      return { status: 'ok' as const, transaction };
    }),
    destroy: vi.fn(),
    hasActiveTransactions: vi.fn(async () => Boolean(transaction)),
    read: vi.fn().mockResolvedValue(transaction),
  };
}

describe('callbackHandlerFactory', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.cookieFactory.mockResolvedValue({ get: vi.fn(), set: vi.fn() });
    mocks.discoverOIDC.mockResolvedValue({ issuer: 'https://id.example.com' });
    mocks.authorizationCodeGrant.mockResolvedValue({
      id_token: createIdToken({ auth_time: epoch() }),
    });
    mocks.fromTokenEndpointResponse.mockReturnValue({
      user: { tnt: 'tenant' },
    });
  });

  it('rejects unsupported HTTP methods with 405', async () => {
    const response = await handler()(
      new Request('https://app.example.com/auth/callback', { method: 'PUT' }),
    );
    expect(response.status).toBe(405);
    expect(response.headers.get('allow')).toBe('GET, POST');
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
  });

  it('exchanges the code, stores the session, and redirects to returnTo with 303', async () => {
    const transactionStore = mockTx({
      code_verifier: 'verifier',
      max_age: 300,
      nonce: 'nonce',
      response_mode: 'query',
      return_to: 'https://app.example.com/profile',
      state: 'state',
    });
    const sessionStore = { set: vi.fn() };
    mocks.transactionStoreFactory.mockReturnValue(transactionStore);
    mocks.sessionStoreFactory.mockReturnValue(sessionStore);

    const response = await handler({
      tokenParameters: { audience: 'api' },
    })(
      new Request('https://app.example.com/auth/callback?code=abc&state=state'),
    );

    expect(mocks.cookieFactory).toHaveBeenCalledWith();
    expect(mocks.authorizationCodeGrant).toHaveBeenCalledWith(
      { issuer: 'https://id.example.com' },
      new URL('https://app.example.com/auth/callback?code=abc&state=state'),
      {
        expectedNonce: 'nonce',
        expectedState: 'state',
        idTokenExpected: true,
        maxAge: 300,
        pkceCodeVerifier: 'verifier',
      },
      { audience: 'api' },
    );
    expect(sessionStore.set).toHaveBeenCalledWith({
      user: { tnt: 'tenant' },
    });
    expect(response.status).toBe(303);
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    expect(response.headers.get('location')).toBe(
      'https://app.example.com/profile',
    );
  });

  it('validates explicit max_age: 0 and rejects missing or stale auth_time', async () => {
    const tx = {
      code_verifier: 'verifier',
      max_age: 0,
      nonce: 'nonce',
      response_mode: 'query',
      state: 'state',
    };
    mocks.sessionStoreFactory.mockReturnValue({ set: vi.fn() });

    // Fresh auth_time succeeds
    mocks.transactionStoreFactory.mockReturnValue(mockTx(tx));
    mocks.authorizationCodeGrant.mockResolvedValueOnce({
      id_token: createIdToken({ auth_time: epoch() }),
    });
    const ok = await handler()(
      new Request('https://app.example.com/auth/callback?code=abc&state=state'),
    );
    expect(ok.status).toBe(303);
    expect(mocks.authorizationCodeGrant).toHaveBeenCalledWith(
      expect.anything(),
      expect.anything(),
      expect.objectContaining({ maxAge: 0 }),
      undefined,
    );

    // Missing auth_time rejected
    mocks.transactionStoreFactory.mockReturnValue(mockTx(tx));
    mocks.authorizationCodeGrant.mockResolvedValueOnce({
      id_token: createIdToken(),
    });
    await expect(
      handler()(
        new Request(
          'https://app.example.com/auth/callback?code=abc&state=state',
        ),
      ),
    ).rejects.toMatchObject({
      code: 'ERR_CALLBACK_HANDLER_FAILURE',
      status: 400,
    });

    // Stale auth_time rejected
    mocks.transactionStoreFactory.mockReturnValue(mockTx(tx));
    mocks.authorizationCodeGrant.mockResolvedValueOnce({
      id_token: createIdToken({ auth_time: epoch() - 120 }),
    });
    await expect(
      handler()(
        new Request(
          'https://app.example.com/auth/callback?code=abc&state=state',
        ),
      ),
    ).rejects.toMatchObject({
      code: 'ERR_CALLBACK_HANDLER_FAILURE',
      status: 400,
    });
  });

  it('rejects response_mode mismatches, duplicate params, mixed query+body, and ambiguous code+error', async () => {
    mocks.sessionStoreFactory.mockReturnValue({ set: vi.fn() });

    // POST received when query mode was requested -> 400
    mocks.transactionStoreFactory.mockReturnValue(
      mockTx({
        code_verifier: 'verifier',
        nonce: 'nonce',
        response_mode: 'query',
        state: 'state',
      }),
    );
    await expect(
      handler()(
        new Request('https://app.example.com/auth/callback', {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ code: 'abc', state: 'state' }),
        }),
      ),
    ).rejects.toMatchObject({ status: 400 });

    // GET received when form_post mode was requested -> 400
    mocks.transactionStoreFactory.mockReturnValue(
      mockTx({
        code_verifier: 'verifier',
        nonce: 'nonce',
        response_mode: 'form_post',
        state: 'state',
      }),
    );
    await expect(
      handler()(
        new Request(
          'https://app.example.com/auth/callback?code=abc&state=state',
        ),
      ),
    ).rejects.toMatchObject({ status: 400 });

    // Duplicate query parameters -> 400
    mocks.transactionStoreFactory.mockReturnValue(
      mockTx({
        code_verifier: 'verifier',
        nonce: 'nonce',
        response_mode: 'query',
        state: 'state',
      }),
    );
    await expect(
      handler()(
        new Request(
          'https://app.example.com/auth/callback?code=a&code=b&state=state',
        ),
      ),
    ).rejects.toMatchObject({ status: 400 });

    // Mixed query + form_post body -> 400
    await expect(
      handler(undefined, { authorization: { response_mode: 'form_post' } })(
        new Request('https://app.example.com/auth/callback?state=query', {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ code: 'abc', state: 'state' }),
        }),
      ),
    ).rejects.toMatchObject({ status: 400 });

    // Both code and error present -> 400
    await expect(
      handler()(
        new Request(
          'https://app.example.com/auth/callback?code=abc&error=access_denied&state=state',
        ),
      ),
    ).rejects.toMatchObject({ status: 400 });
  });

  it('rejects callbacks on untrusted hosts', async () => {
    await expect(
      handler()(
        new Request(
          'https://evil.example.com/auth/callback?code=abc&state=state',
        ),
      ),
    ).rejects.toMatchObject({ status: 400 });
  });

  it('follows a successful form_post callback to a GET-only landing page', async () => {
    let callback: ReturnType<typeof handler>;
    const server = createServer(async (req, res) => {
      if (req.url === '/apps') {
        res.writeHead(req.method === 'GET' ? 200 : 405).end();
        return;
      }
      const response = await callback(
        new Request('https://app.example.com/auth/callback', {
          method: req.method,
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: await text(req),
        }),
      );
      res
        .writeHead(response.status, Object.fromEntries(response.headers))
        .end();
    });
    server.listen(0, '127.0.0.1');
    try {
      await once(server, 'listening');
      const address = server.address();
      assert(address && typeof address === 'object');
      const origin = `http://127.0.0.1:${address.port}`;
      callback = handler(undefined, {
        authorization: { response_mode: 'form_post' },
        trustedHosts: [origin],
      });
      mocks.transactionStoreFactory.mockReturnValue(
        mockTx({
          code_verifier: 'verifier',
          nonce: 'nonce',
          response_mode: 'form_post',
          state: 'state',
          return_to: new URL('/apps', origin).href,
        }),
      );
      mocks.sessionStoreFactory.mockReturnValue({ set: vi.fn() });
      const landing = await fetch(new URL('/auth/callback', origin), {
        method: 'POST',
        body: new URLSearchParams({ code: 'abc', state: 'state' }),
      });
      expect(landing.redirected).toBe(true);
      expect(landing.url).toBe(new URL('/apps', origin).href);
      expect(landing.status).toBe(200);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('redirects to the configured base URL when returnTo is missing', async () => {
    mocks.transactionStoreFactory.mockReturnValue(
      mockTx({
        code_verifier: 'verifier',
        nonce: 'nonce',
        response_mode: 'query',
        state: 'state',
      }),
    );
    mocks.sessionStoreFactory.mockReturnValue({ set: vi.fn() });

    const response = await handler()(
      new Request('https://app.example.com/auth/callback?code=abc&state=state'),
    );

    expect(response.headers.get('location')).toBe('https://app.example.com/');
  });

  it('cleans up the transaction and displays a sanitized message when consent is denied', async () => {
    const transactionStore = mockTx({
      code_verifier: 'verifier',
      nonce: 'nonce',
      response_mode: 'query',
      state: 'state',
    });
    const sessionStore = { set: vi.fn() };
    mocks.transactionStoreFactory.mockReturnValue(transactionStore);
    mocks.sessionStoreFactory.mockReturnValue(sessionStore);

    const response = await handler()(
      new Request(
        'https://app.example.com/auth/callback?error=access_denied&error_description=The+resource+owner+denied+the+request.&state=state',
      ),
    );

    expect(transactionStore.consume).toHaveBeenCalledWith('state');
    expect(mocks.discoverOIDC).not.toHaveBeenCalled();
    expect(mocks.authorizationCodeGrant).not.toHaveBeenCalled();
    expect(sessionStore.set).not.toHaveBeenCalled();
    expect(response.status).toBe(403);
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
    expect(response.headers.get('content-type')).toBe(
      'text/html; charset=utf-8',
    );
    const body = await response.text();
    expect(body).toContain('Sign-in was not completed');
    expect(body).toContain('You did not grant permission to continue.');
    expect(body).not.toContain('The resource owner denied the request.');
    expect(body).toContain('window.opener.postMessage');
    expect(body).toContain('"type":"mondo-auth:authorization-error"');
    expect(body).toContain('window.close()');
  });

  it('redirects verified authorization errors to the configured error route with 303', async () => {
    const transactionStore = mockTx({
      code_verifier: 'verifier',
      nonce: 'nonce',
      response_mode: 'query',
      state: 'state',
    });
    const sessionStore = { set: vi.fn() };
    mocks.transactionStoreFactory.mockReturnValue(transactionStore);
    mocks.sessionStoreFactory.mockReturnValue(sessionStore);

    const response = await handler(undefined, {
      routes: { authorizationError: '/auth/denied' },
    })(
      new Request(
        'https://app.example.com/auth/callback?error=access_denied&error_description=The+resource+owner+denied+the+request.&state=state',
      ),
    );

    expect(transactionStore.consume).toHaveBeenCalledWith('state');
    expect(mocks.discoverOIDC).not.toHaveBeenCalled();
    expect(mocks.authorizationCodeGrant).not.toHaveBeenCalled();
    expect(sessionStore.set).not.toHaveBeenCalled();
    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe(
      'https://app.example.com/auth/denied?error=access_denied',
    );
  });

  it('handles form_post authorization errors', async () => {
    const transactionStore = mockTx({
      code_verifier: 'verifier',
      nonce: 'nonce',
      response_mode: 'form_post',
      state: 'state',
    });
    const sessionStore = { set: vi.fn() };
    mocks.transactionStoreFactory.mockReturnValue(transactionStore);
    mocks.sessionStoreFactory.mockReturnValue(sessionStore);

    const response = await handler(undefined, {
      authorization: { response_mode: 'form_post' },
      routes: { authorizationError: '/auth/denied' },
    })(
      new Request('https://app.example.com/auth/callback', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({
          error: 'access_denied',
          error_description: 'The resource owner denied the request.',
          state: 'state',
        }),
      }),
    );

    expect(mocks.discoverOIDC).not.toHaveBeenCalled();
    expect(mocks.authorizationCodeGrant).not.toHaveBeenCalled();
    expect(sessionStore.set).not.toHaveBeenCalled();
    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe(
      'https://app.example.com/auth/denied?error=access_denied',
    );
  });

  it('does not reflect untrusted provider error_description in HTML or popup script', async () => {
    mocks.transactionStoreFactory.mockReturnValue(
      mockTx({
        code_verifier: 'verifier',
        nonce: 'nonce',
        response_mode: 'query',
        state: 'state',
      }),
    );
    mocks.sessionStoreFactory.mockReturnValue({ set: vi.fn() });

    const response = await handler()(
      new Request(
        'https://app.example.com/auth/callback?error=server_error&error_description=%3Cscript%3Ealert(1)%3C%2Fscript%3E&state=state',
      ),
    );

    expect(response.status).toBe(400);
    const body = await response.text();
    expect(body).not.toContain('alert(1)');
    expect(body).not.toContain('window.close()');
  });

  it('wraps authorization errors with mismatched state as a callback handler error', async () => {
    mocks.transactionStoreFactory.mockReturnValue(
      mockTx({
        code_verifier: 'verifier',
        nonce: 'nonce',
        response_mode: 'query',
        state: 'state',
      }),
    );
    mocks.sessionStoreFactory.mockReturnValue({ set: vi.fn() });

    await expect(
      handler()(
        new Request(
          'https://app.example.com/auth/callback?error=access_denied&state=other',
        ),
      ),
    ).rejects.toMatchObject({
      code: 'ERR_CALLBACK_HANDLER_FAILURE',
      cause: expect.objectContaining({
        message: 'State parameter mismatch in Authorization Response.',
        status: 400,
      }),
    });
  });

  it('redirects callback handler failures to the configured error route with 303', async () => {
    mocks.transactionStoreFactory.mockReturnValue(mockTx(undefined));
    mocks.sessionStoreFactory.mockReturnValue({ set: vi.fn() });

    const response = await handler(undefined, {
      routes: { callbackError: '/auth/callback-problem' },
    })(
      new Request('https://app.example.com/auth/callback?code=abc&state=state'),
    );

    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe(
      'https://app.example.com/auth/callback-problem?error=callback_error',
    );
  });

  it('sends a failed POST callback to its configured error page with a GET redirect', async () => {
    mocks.transactionStoreFactory.mockReturnValue(mockTx(undefined));
    const response = await handler(undefined, {
      routes: { callbackError: '/auth/problem' },
    })(
      new Request('https://app.example.com/auth/callback', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ code: 'expired', state: 'old' }),
      }),
    );
    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe(
      'https://app.example.com/auth/problem?error=callback_error',
    );
  });

  it('wraps missing transaction state as a callback handler error without destroying unrelated active logins', async () => {
    const missingTx = mockTx(undefined);
    mocks.transactionStoreFactory.mockReturnValue(missingTx);
    mocks.sessionStoreFactory.mockReturnValue({ set: vi.fn() });

    await expect(
      handler()(
        new Request(
          'https://app.example.com/auth/callback?code=abc&state=state',
        ),
      ),
    ).rejects.toMatchObject({
      code: 'ERR_CALLBACK_HANDLER_FAILURE',
      cause: expect.objectContaining({
        status: 400,
      }),
    });

    // Missing `state` parameter when an unrelated active transaction exists must NOT destroy it.
    const activeTx = mockTx({
      code_verifier: 'verifier',
      nonce: 'nonce',
      response_mode: 'query',
      state: 'active-state',
    });
    mocks.transactionStoreFactory.mockReturnValue(activeTx);
    await expect(
      handler()(new Request('https://app.example.com/auth/callback?code=abc')),
    ).rejects.toMatchObject({
      code: 'ERR_CALLBACK_HANDLER_FAILURE',
      cause: expect.objectContaining({
        message: 'Missing state parameter in Authorization Response.',
        status: 400,
      }),
    });
    expect(activeTx.destroy).not.toHaveBeenCalled();
    expect(activeTx.read).not.toHaveBeenCalled();
  });

  it('rejects return_to destinations containing ASCII control characters', async () => {
    mocks.transactionStoreFactory.mockReturnValue(
      mockTx({
        code_verifier: 'verifier',
        nonce: 'nonce',
        response_mode: 'query',
        return_to: 'https://preview.example.com/ok\r\nX-Injected: 1',
        state: 'ctrl-state',
      }),
    );
    const setMock = vi.fn();
    mocks.sessionStoreFactory.mockReturnValue({ set: setMock });

    await expect(
      handler(undefined, { trustedHosts: ['preview.example.com'] })(
        new Request(
          'https://app.example.com/auth/callback?code=abc&state=ctrl-state',
        ),
      ),
    ).rejects.toMatchObject({
      code: 'ERR_CALLBACK_HANDLER_FAILURE',
      cause: expect.objectContaining({
        message: 'Invalid login return destination.',
        status: 400,
      }),
    });
    expect(setMock).not.toHaveBeenCalled();
  });

  it('allows up to 30 seconds of IdP clock skew on max_age while rejecting auth_time older than max_age + 30s', async () => {
    const now = epoch();
    const setMock = vi.fn();
    mocks.sessionStoreFactory.mockReturnValue({ set: setMock });

    // 10s skew on max_age: 0 is within openid-client's 30s clock tolerance and succeeds.
    mocks.transactionStoreFactory.mockReturnValue(
      mockTx({
        code_verifier: 'verifier',
        max_age: 0,
        nonce: 'nonce',
        response_mode: 'query',
        state: 'skew-ok',
      }),
    );
    mocks.authorizationCodeGrant.mockResolvedValueOnce({
      id_token: createIdToken({ auth_time: now - 10 }),
    });
    const okRes = await handler()(
      new Request(
        'https://app.example.com/auth/callback?code=abc&state=skew-ok',
      ),
    );
    expect(okRes.status).toBe(303);

    // 35s skew on max_age: 0 exceeds the 30s clock tolerance and is rejected.
    mocks.transactionStoreFactory.mockReturnValue(
      mockTx({
        code_verifier: 'verifier',
        max_age: 0,
        nonce: 'nonce',
        response_mode: 'query',
        state: 'skew-stale',
      }),
    );
    mocks.authorizationCodeGrant.mockResolvedValueOnce({
      id_token: createIdToken({ auth_time: now - 35 }),
    });
    await expect(
      handler()(
        new Request(
          'https://app.example.com/auth/callback?code=abc&state=skew-stale',
        ),
      ),
    ).rejects.toMatchObject({
      code: 'ERR_CALLBACK_HANDLER_FAILURE',
      cause: expect.objectContaining({
        status: 400,
      }),
    });
  });
});

function handler(
  options?: Parameters<ReturnType<typeof callbackHandlerFactory>>[0],
  config?: Parameters<typeof createTestConfig>[0],
) {
  return callbackHandlerFactory({
    cookies: mocks.cookieFactory,
    config: createTestConfig(config),
  })(options);
}
