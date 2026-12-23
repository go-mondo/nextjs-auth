import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ConfigError } from '../errors/config';
import { getConfig } from './config';
import schema, {
  DEFAULT_SESSION_ABSOLUTE_DURATION,
  DEFAULT_SESSION_IDLE_DURATION,
  DEFAULT_TRANSACTION_TTL,
} from './schema';

const validConfig = {
  baseURL: 'https://app.example.com/',
  clientId: 'client-id',
  clientSecret: 'client-secret',
  issuerBaseURL: 'https://identity.example.com/',
  secret: '01234567890123456789012345678901',
};
const validConfigWithoutBaseURL = {
  clientId: validConfig.clientId,
  clientSecret: validConfig.clientSecret,
  issuerBaseURL: validConfig.issuerBaseURL,
  secret: validConfig.secret,
};

const envNames = [
  'MONDO_SECRET',
  'MONDO_ISSUER_BASE_URL',
  'MONDO_CLIENT_ID',
  'MONDO_CLIENT_SECRET',
  'MONDO_AUDIENCE',
  'MONDO_SCOPE',
  'MONDO_TRUSTED_HOSTS',
  'APP_BASE_URL',
  'NEXT_PUBLIC_APP_BASE_URL',
  'NEXT_PUBLIC_LOGIN_ROUTE',
  'NEXT_PUBLIC_SESSION_ROUTE',
  'NEXT_PUBLIC_ACCESS_TOKEN_ROUTE',
  'CALLBACK_ROUTE',
  'LOGOUT_ROUTE',
  'SESSION_ROUTE',
  'ACCESS_TOKEN_ROUTE',
  'AUTHORIZATION_ERROR_ROUTE',
  'LOGIN_ERROR_ROUTE',
  'CALLBACK_ERROR_ROUTE',
  'POST_LOGOUT_REDIRECT_ROUTE',
  'MONDO_SESSION_NAME',
  'MONDO_SESSION_IDLE_DURATION',
  'MONDO_SESSION_ABSOLUTE_DURATION',
  'MONDO_COOKIE_DOMAIN',
  'MONDO_COOKIE_PATH',
  'MONDO_COOKIE_SECURE',
  'MONDO_COOKIE_SAME_SITE',
  'MONDO_TRANSACTION_COOKIE_NAME',
  'MONDO_TRANSACTION_TTL',
  'MONDO_TRANSACTION_COOKIE_DOMAIN',
  'MONDO_TRANSACTION_COOKIE_PATH',
  'MONDO_TRANSACTION_COOKIE_SECURE',
  'MONDO_TRANSACTION_COOKIE_SAME_SITE',
] as const;
const originalEnv = new Map(envNames.map((name) => [name, process.env[name]]));

describe('getConfig', () => {
  beforeEach(() => {
    clearEnv();
  });

  afterEach(() => {
    restoreEnv();
  });

  it('validates and normalizes the core configuration with bounded lifetime defaults', () => {
    const config = getConfig({
      ...validConfig,
      authorization: {
        audience: 'https://api.example.com',
        scope: 'openid profile email offline_access',
      },
    });

    expect(config.baseURL).toBe('https://app.example.com');
    expect(config.issuerBaseURL).toBe('https://identity.example.com');
    expect(config.routes).toMatchObject({
      login: '/auth/login',
      callback: '/auth/callback',
      logout: '/auth/logout',
      session: '/auth/session',
      accessToken: '/auth/access-token',
    });
    expect(config.session.name).toBe('__Host-Mondo');
    expect(config.session.idleDuration).toBe(DEFAULT_SESSION_IDLE_DURATION);
    expect(config.session.absoluteDuration).toBe(
      DEFAULT_SESSION_ABSOLUTE_DURATION,
    );
    expect(config.transaction.name).toBe('__Host-Mondo.Verification');
    expect(config.transaction.ttl).toBe(DEFAULT_TRANSACTION_TTL);
    expect(config.authorization.audience).toBe('https://api.example.com');
  });

  it('allows idle session updates to be disabled when bounded absolute expiry is set', () => {
    const config = getConfig({
      ...validConfig,
      session: {
        idleDuration: false,
        absoluteDuration: 3600,
      },
    });

    expect(config.session.idleDuration).toBe(false);
    expect(config.session.absoluteDuration).toBe(3600);
  });

  it('rejects unbounded or invalid session absoluteDuration values', () => {
    expect(() =>
      getConfig({
        ...validConfig,
        session: {
          absoluteDuration: 0,
        },
      }),
    ).toThrow(ConfigError);

    expect(() =>
      getConfig({
        ...validConfig,
        session: {
          absoluteDuration: false as unknown as number,
        },
      }),
    ).toThrow(ConfigError);
  });

  it('uses the public session route when no server-only session route is set', () => {
    process.env.NEXT_PUBLIC_SESSION_ROUTE = '/api/session';

    const config = getConfig(validConfig);

    expect(config.routes.session).toBe('/api/session');
  });

  it('uses the public access-token route when no server-only access-token route is set', () => {
    process.env.NEXT_PUBLIC_ACCESS_TOKEN_ROUTE = '/api/access-token';

    const config = getConfig(validConfig);

    expect(config.routes.accessToken).toBe('/api/access-token');
  });

  it('allows server-only apps to disable browser access-token delivery', () => {
    expect(
      getConfig({
        ...validConfig,
        routes: { accessToken: false },
      }).routes.accessToken,
    ).toBe(false);

    process.env.ACCESS_TOKEN_ROUTE = 'false';
    expect(getConfig(validConfig).routes.accessToken).toBe(false);
  });

  it('reads the base URL from APP_BASE_URL', () => {
    process.env.APP_BASE_URL = 'app.example.com';

    const config = getConfig(validConfigWithoutBaseURL);

    expect(config.baseURL).toBe('https://app.example.com');
  });

  it('falls back to NEXT_PUBLIC_APP_BASE_URL for the base URL', () => {
    process.env.NEXT_PUBLIC_APP_BASE_URL = 'https://public.example.com';

    const config = getConfig(validConfigWithoutBaseURL);

    expect(config.baseURL).toBe('https://public.example.com');
  });

  it('reads MONDO_TRUSTED_HOSTS and MONDO_TRANSACTION_TTL from environment', () => {
    process.env.MONDO_TRUSTED_HOSTS =
      'preview.example.dev, *.previews.example.com, https://staging.example.com:8443';
    process.env.MONDO_TRANSACTION_TTL = '300';

    const config = getConfig(validConfig);

    expect(config.trustedHosts).toEqual([
      'preview.example.dev',
      '*.previews.example.com',
      'https://staging.example.com:8443',
    ]);
    expect(config.transaction.ttl).toBe(300);
  });

  it('rejects non-HTTPS issuers except parsed loopback hosts', () => {
    expect(
      getConfig({
        ...validConfig,
        issuerBaseURL: 'http://localhost:3001',
      }).issuerBaseURL,
    ).toBe('http://localhost:3001');

    expect(
      getConfig({
        ...validConfig,
        issuerBaseURL: 'http://127.0.0.1:3001',
      }).issuerBaseURL,
    ).toBe('http://127.0.0.1:3001');

    expect(
      getConfig({
        ...validConfig,
        issuerBaseURL: 'http://[::1]:3001',
      }).issuerBaseURL,
    ).toBe('http://[::1]:3001');

    expect(() =>
      getConfig({
        ...validConfig,
        issuerBaseURL: 'http://identity.example.com',
      }),
    ).toThrow(ConfigError);

    expect(() =>
      getConfig({
        ...validConfig,
        issuerBaseURL: 'http://localhost.evil.com',
      }),
    ).toThrow(ConfigError);

    expect(() =>
      getConfig({
        ...validConfig,
        issuerBaseURL: 'https://user:pass@identity.example.com',
      }),
    ).toThrow(ConfigError);
  });

  it('allows max_age: 0 for immediate re-authentication', () => {
    const config = getConfig({
      ...validConfig,
      authorization: { max_age: 0 },
    });

    expect(config.authorization.max_age).toBe(0);
  });

  it('supports stable keyed secret maps and rejects non-numeric keys', () => {
    const config = getConfig({
      ...validConfig,
      secret: {
        '2': '22222222222222222222222222222222',
        '1': '11111111111111111111111111111111',
      },
    });
    expect(config.secret).toEqual({
      '2': '22222222222222222222222222222222',
      '1': '11111111111111111111111111111111',
    });

    expect(() =>
      getConfig({
        ...validConfig,
        secret: {
          bad: '22222222222222222222222222222222',
        },
      }),
    ).toThrow(ConfigError);
  });

  it('reads route overrides from explicit route environment variables', () => {
    process.env.NEXT_PUBLIC_LOGIN_ROUTE = '/api/login';
    process.env.CALLBACK_ROUTE = '/api/callback';
    process.env.LOGOUT_ROUTE = '/api/logout';
    process.env.SESSION_ROUTE = '/api/session/server';
    process.env.ACCESS_TOKEN_ROUTE = '/api/access-token/server';
    process.env.AUTHORIZATION_ERROR_ROUTE = '/auth/problem';
    process.env.LOGIN_ERROR_ROUTE = '/auth/login-error';
    process.env.CALLBACK_ERROR_ROUTE = '/auth/callback-error';
    process.env.POST_LOGOUT_REDIRECT_ROUTE = '/signed-out';

    const config = getConfig(validConfig);

    expect(config.routes).toMatchObject({
      login: '/api/login',
      callback: '/api/callback',
      logout: '/api/logout',
      session: '/api/session/server',
      accessToken: '/api/access-token/server',
      authorizationError: '/auth/problem',
      loginError: '/auth/login-error',
      callbackError: '/auth/callback-error',
      postLogoutRedirect: '/signed-out',
    });
  });

  it('throws a readable error when required configuration is missing', () => {
    expect(() => getConfig({ clientId: 'client-id' })).toThrow(ConfigError);
    expect(() => getConfig({ clientId: 'client-id' })).toThrow(
      'Invalid @go-mondo/auth-js configuration',
    );

    try {
      getConfig({ clientId: 'client-id' });
    } catch (error) {
      expect(error).toBeInstanceOf(ConfigError);
      expect((error as ConfigError).issues).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            message: expect.any(String),
            path: expect.any(Array),
          }),
        ]),
      );
    }
  });

  it('rejects route paths that contain double slashes', () => {
    expect(() =>
      getConfig({
        ...validConfig,
        routes: {
          callback: '/auth//callback',
        },
      }),
    ).toThrow('- routes.callback: Must not contain "//".');
  });

  it('rejects domain-scoped __Host session cookies', () => {
    expect(() =>
      getConfig({
        ...validConfig,
        session: {
          cookie: {
            domain: 'example.com',
          },
        },
      }),
    ).toThrow(
      '- session.cookie.domain: __Host- cookies must not set a domain.',
    );
  });

  it('rejects non-root __Host session cookie paths', () => {
    expect(() =>
      getConfig({
        ...validConfig,
        session: {
          cookie: {
            path: '/auth',
          },
        },
      }),
    ).toThrow('- session.cookie.path: __Host- cookies must use path "/".');
  });

  it('rejects insecure prefixed transaction cookies', () => {
    expect(() =>
      getConfig({
        ...validConfig,
        transaction: {
          cookie: {
            secure: false,
          },
        },
      }),
    ).toThrow(
      '- transaction.cookie.secure: __Host- and __Secure- cookies must be secure.',
    );
  });

  it('rejects invalid cookie names, sameSite none without secure, and oversized cookie attributes', () => {
    expect(() =>
      getConfig({
        ...validConfig,
        session: { name: 'bad;cookie=name' },
      }),
    ).toThrow(ConfigError);

    expect(() =>
      getConfig({
        ...validConfig,
        session: {
          name: 'Mondo',
          cookie: { sameSite: 'none', secure: false },
        },
      }),
    ).toThrow(ConfigError);

    expect(() =>
      getConfig({
        ...validConfig,
        session: {
          name: `Mondo-${'a'.repeat(3900)}`,
          cookie: { secure: true },
        },
      }),
    ).toThrow(ConfigError);
  });

  it('allows domain-scoped cookies when the caller opts out of __Host names', () => {
    const config = getConfig({
      ...validConfig,
      session: {
        name: '__Secure-Mondo',
        cookie: {
          domain: 'example.com',
        },
      },
      transaction: {
        name: '__Secure-Mondo.Verification',
        cookie: {
          domain: 'example.com',
        },
      },
    });

    expect(config.session.cookie.domain).toBe('example.com');
    expect(config.transaction.cookie.domain).toBe('example.com');
  });

  it('rejects error routes that match built-in auth routes', () => {
    expect(() =>
      getConfig({
        ...validConfig,
        routes: {
          authorizationError: '/auth/callback',
          loginError: '/auth/login',
          callbackError: '/auth/access-token',
        },
      }),
    ).toThrow(
      '- routes.authorizationError: Must not match a built-in auth route.',
    );
  });

  it('describes the schema for generated docs and debugging', () => {
    expect(schema.description).toBe(
      'Validated configuration for @go-mondo/auth-js.',
    );
    expect(schema.shape.authorization.description).toContain(
      'Authorization URL parameters',
    );
    expect(schema.shape.routes.description).toBe(
      'Application routes mounted by the auth client.',
    );
  });

  it('rejects backslash paths, malformed trusted hosts, case-insensitive __host- violations, fractional durations, unsafe secret IDs, and route collisions', () => {
    expect(() =>
      getConfig({
        ...validConfig,
        routes: { loginError: '/\\evil.com' },
      }),
    ).toThrow(ConfigError);

    expect(() =>
      getConfig({
        ...validConfig,
        session: { cookie: { path: '/;SameSite=None' } },
      }),
    ).toThrow(ConfigError);

    for (const badHost of [
      'user:pass@example.com',
      'example.com\\',
      '*.com.',
    ]) {
      expect(() =>
        getConfig({ ...validConfig, trustedHosts: [badHost] }),
      ).toThrow(ConfigError);
    }

    expect(() =>
      getConfig({
        ...validConfig,
        session: { name: '__host-app', cookie: { secure: false } },
      }),
    ).toThrow(ConfigError);

    expect(() =>
      getConfig({
        ...validConfig,
        session: { absoluteDuration: 60.5 },
      }),
    ).toThrow(ConfigError);

    expect(() =>
      getConfig({
        ...validConfig,
        secret: { '202612220447530001': validConfig.secret },
      }),
    ).toThrow(ConfigError);

    expect(() =>
      getConfig({
        ...validConfig,
        baseURL: 'https://app.example.com/subpath',
      }),
    ).toThrow(ConfigError);

    expect(() =>
      getConfig({
        ...validConfig,
        baseURL: 'https://app.example.com?foo=bar',
      }),
    ).toThrow(ConfigError);

    expect(() =>
      getConfig({
        ...validConfig,
        routes: { login: '/auth/same', callback: '/auth/same' },
      }),
    ).toThrow(ConfigError);

    expect(() =>
      getConfig({
        ...validConfig,
        routes: { login: '' },
      }),
    ).toThrow(ConfigError);

    process.env.APP_BASE_URL = 'HTTPS://app.example.com';
    expect(
      getConfig({
        secret: validConfig.secret,
        issuerBaseURL: validConfig.issuerBaseURL,
        clientId: validConfig.clientId,
        clientSecret: validConfig.clientSecret,
      }).baseURL,
    ).toBe('https://app.example.com');

    // Empty query/hash, backslashes, and protocol-relative or non-http(s) APP_BASE_URL are rejected.
    for (const badUrl of [
      'https://app.example.com?',
      'https://app.example.com#',
      'https://app.example.com\\',
      'https:///app.example.com',
    ]) {
      expect(() => getConfig({ ...validConfig, baseURL: badUrl })).toThrow(
        ConfigError,
      );
      expect(() =>
        getConfig({ ...validConfig, issuerBaseURL: badUrl }),
      ).toThrow(ConfigError);
    }

    for (const badEnvBaseUrl of [
      '//evil.example.com',
      'ftp://evil.example.com',
    ]) {
      process.env.APP_BASE_URL = badEnvBaseUrl;
      expect(() =>
        getConfig({
          secret: validConfig.secret,
          issuerBaseURL: validConfig.issuerBaseURL,
          clientId: validConfig.clientId,
          clientSecret: validConfig.clientSecret,
        }),
      ).toThrow(ConfigError);
    }

    // Trims whitespace around APP_BASE_URL before checking scheme.
    process.env.APP_BASE_URL = '  https://app.example.com  ';
    expect(
      getConfig({
        secret: validConfig.secret,
        issuerBaseURL: validConfig.issuerBaseURL,
        clientId: validConfig.clientId,
        clientSecret: validConfig.clientSecret,
      }).baseURL,
    ).toBe('https://app.example.com');

    process.env.APP_BASE_URL = '  app.example.com  ';
    expect(
      getConfig({
        secret: validConfig.secret,
        issuerBaseURL: validConfig.issuerBaseURL,
        clientId: validConfig.clientId,
        clientSecret: validConfig.clientSecret,
      }).baseURL,
    ).toBe('https://app.example.com');

    // Explicit `{ trustedHosts: undefined }` falls back to MONDO_TRUSTED_HOSTS.
    process.env.MONDO_TRUSTED_HOSTS =
      'preview.example.com, *.previews.example.com';
    expect(
      getConfig({
        ...validConfig,
        trustedHosts: undefined,
      }).trustedHosts,
    ).toEqual(['preview.example.com', '*.previews.example.com']);

    // Explicit `undefined` overrides across top-level and nested sections preserve env vars.
    process.env.MONDO_SECRET = validConfig.secret;
    process.env.MONDO_ISSUER_BASE_URL = validConfig.issuerBaseURL;
    process.env.APP_BASE_URL = validConfig.baseURL;
    process.env.MONDO_CLIENT_ID = validConfig.clientId;
    process.env.MONDO_CLIENT_SECRET = validConfig.clientSecret;
    process.env.MONDO_SCOPE = 'openid email';
    process.env.MONDO_SESSION_NAME = 'custom-app';
    process.env.MONDO_COOKIE_DOMAIN = 'example.com';
    process.env.MONDO_COOKIE_SECURE = 'false';
    process.env.MONDO_TRANSACTION_COOKIE_NAME = 'custom-tx';
    process.env.MONDO_TRANSACTION_COOKIE_SECURE = 'false';

    const merged = getConfig({
      secret: undefined,
      baseURL: undefined,
      authorization: { scope: undefined },
      session: {
        name: undefined,
        cookie: { domain: undefined, secure: undefined },
      },
      transaction: {
        name: undefined,
        cookie: { secure: undefined },
      },
    });
    expect(merged.secret).toBe(validConfig.secret);
    expect(merged.baseURL).toBe('https://app.example.com');
    expect(merged.authorization.scope).toBe('openid email');
    expect(merged.session.name).toBe('custom-app');
    expect(merged.session.cookie.domain).toBe('example.com');
    expect(merged.session.cookie.secure).toBe(false);
    expect(merged.transaction.name).toBe('custom-tx');
    expect(merged.transaction.cookie.secure).toBe(false);

    // Empty and whitespace-only optional env vars fall back to defaults instead of throwing or clearing scope.
    clearEnv();
    process.env.MONDO_SCOPE = '';
    process.env.MONDO_AUDIENCE = '   ';
    process.env.MONDO_SESSION_NAME = '';
    process.env.MONDO_COOKIE_DOMAIN = '';
    process.env.MONDO_COOKIE_SAME_SITE = '  ';
    process.env.MONDO_SESSION_IDLE_DURATION = '   ';
    process.env.MONDO_SESSION_ABSOLUTE_DURATION = '   ';
    process.env.MONDO_TRANSACTION_COOKIE_NAME = '';
    process.env.MONDO_TRANSACTION_TTL = '   ';
    const withBlankEnv = getConfig(validConfig);
    expect(withBlankEnv.authorization.scope).toBe('openid profile email');
    expect(withBlankEnv.authorization.audience).toBeUndefined();
    expect(withBlankEnv.session.name).toBe('__Host-Mondo');
    expect(withBlankEnv.session.cookie.domain).toBeUndefined();
    expect(withBlankEnv.session.cookie.sameSite).toBe('lax');
    expect(withBlankEnv.transaction.name).toBe('__Host-Mondo.Verification');

    // Transaction cookie names colliding with session piece or overlay slot names are rejected.
    for (const collidingTxName of [
      '__Host-Mondo.Touch.0',
      '__Host-Mondo.Refresh.1',
      '__Host-Mondo.Session.0',
      '__Host-Mondo.Authorization.9',
    ]) {
      expect(() =>
        getConfig({
          ...validConfig,
          transaction: { name: collidingTxName },
        }),
      ).toThrow(ConfigError);
    }

    // Session cookie names exceeding the 64-character overlay budget limit are rejected up front.
    expect(() =>
      getConfig({
        ...validConfig,
        session: { name: `__Host-${'a'.repeat(58)}` },
      }),
    ).toThrow(ConfigError);
    expect(
      getConfig({
        ...validConfig,
        session: { name: `__Host-${'a'.repeat(57)}` },
      }).session.name,
    ).toHaveLength(64);
  });
});

function clearEnv() {
  for (const name of envNames) {
    delete process.env[name];
  }
}

function restoreEnv() {
  for (const name of envNames) {
    const originalValue = originalEnv.get(name);

    if (originalValue === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = originalValue;
    }
  }
}
