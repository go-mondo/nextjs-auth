import { describe, expect, it } from 'vitest';
import { createTestConfig } from '../test-utils';
import {
  getAuthorizationRedirectURL,
  isHttpsOrLoopbackUrl,
  isLoopbackHost,
  isTrustedOrigin,
  NO_STORE_CACHE_CONTROL,
  pathOrURLToURL,
  redirect,
  resolveTrustedRequestOrigin,
  toSafeRedirect,
  verifySameOriginRequest,
} from './url';

describe('url helpers', () => {
  it('identifies only parsed loopback hosts', () => {
    expect(isLoopbackHost('localhost')).toBe(true);
    expect(isLoopbackHost('127.0.0.1')).toBe(true);
    expect(isLoopbackHost('[::1]')).toBe(true);
    expect(isLoopbackHost('::1')).toBe(true);
    expect(isLoopbackHost('localhost.evil.com')).toBe(false);
    expect(isLoopbackHost('evil.com')).toBe(false);
  });

  it('requires https except for parsed loopback hosts without credentials', () => {
    expect(isHttpsOrLoopbackUrl(new URL('https://id.example.com'))).toBe(true);
    expect(isHttpsOrLoopbackUrl(new URL('http://localhost:3000'))).toBe(true);
    expect(isHttpsOrLoopbackUrl(new URL('http://127.0.0.1:8080'))).toBe(true);
    expect(isHttpsOrLoopbackUrl(new URL('http://[::1]:3000'))).toBe(true);
    expect(isHttpsOrLoopbackUrl(new URL('http://id.example.com'))).toBe(false);
    expect(
      isHttpsOrLoopbackUrl(new URL('http://localhost.evil.com/auth')),
    ).toBe(false);
    expect(isHttpsOrLoopbackUrl(new URL('http://evil.com/?localhost'))).toBe(
      false,
    );
    expect(
      isHttpsOrLoopbackUrl(new URL('https://user:pass@id.example.com')),
    ).toBe(false);
  });

  it('allows relative and same-origin redirects', () => {
    const base = new URL('https://app.example.com');

    expect(toSafeRedirect('/dashboard?tab=1', base)).toBe(
      'https://app.example.com/dashboard?tab=1',
    );
    expect(toSafeRedirect('https://app.example.com/settings', base)).toBe(
      'https://app.example.com/settings',
    );
  });

  it('rejects cross-origin, protocol-relative, backslash, and malformed redirects', () => {
    const base = new URL('https://app.example.com');

    expect(toSafeRedirect('https://evil.example.com/phish', base)).toBe(
      undefined,
    );
    expect(toSafeRedirect('//evil.example.com/phish', base)).toBeUndefined();
    expect(toSafeRedirect('/\\evil.example.com/phish', base)).toBeUndefined();
    expect(toSafeRedirect('http://[::1', base)).toBeUndefined();
    expect(toSafeRedirect('/ok\r\nSet-Cookie: a=1', base)).toBeUndefined();
  });

  it('builds the callback redirect URL from the trusted request origin when provided', () => {
    const config = createTestConfig({
      baseURL: 'https://app.example.com',
      routes: { callback: '/api/callback' },
    });

    expect(getAuthorizationRedirectURL(config).toString()).toBe(
      'https://app.example.com/api/callback',
    );
    expect(
      getAuthorizationRedirectURL(config, 'https://preview.example.com').href,
    ).toBe('https://preview.example.com/api/callback');
  });

  it('preserves absolute URLs and joins relative paths cleanly', () => {
    const config = createTestConfig({
      baseURL: 'https://app.example.com/',
    });

    expect(
      pathOrURLToURL(config, 'https://other.example.com/done').toString(),
    ).toBe('https://other.example.com/done');
    expect(pathOrURLToURL(config, '/done').toString()).toBe(
      'https://app.example.com/done',
    );
    expect(
      pathOrURLToURL(config, new URL('https://app.example.com/url')).toString(),
    ).toBe('https://app.example.com/url');
  });

  it('validates public request origins against baseURL and configured trustedHosts', () => {
    const config = createTestConfig({
      baseURL: 'https://app.example.com',
      trustedHosts: [
        'preview.example.dev',
        '*.previews.example.com',
        'https://staging.example.com:8443',
      ],
    });

    expect(isTrustedOrigin(config, 'https://app.example.com')).toBe(true);
    expect(isTrustedOrigin(config, 'https://preview.example.dev')).toBe(true);
    expect(isTrustedOrigin(config, 'https://pr-42.previews.example.com')).toBe(
      true,
    );
    expect(isTrustedOrigin(config, 'https://staging.example.com:8443')).toBe(
      true,
    );

    // Untrusted hosts, suffix attacks, wrong ports, and insecure HTTP rejected
    expect(isTrustedOrigin(config, 'https://evil.example.com')).toBe(false);
    expect(isTrustedOrigin(config, 'https://previews.example.com')).toBe(false);
    expect(isTrustedOrigin(config, 'https://evilpreviews.example.com')).toBe(
      false,
    );
    expect(isTrustedOrigin(config, 'http://preview.example.dev')).toBe(false);
    expect(isTrustedOrigin(config, 'https://staging.example.com')).toBe(false);
    expect(
      resolveTrustedRequestOrigin(
        config,
        'https://evil.example.com/auth/login',
      ),
    ).toBeUndefined();
  });

  it('matches explicit default ports without allowing non-default ports', () => {
    const config = createTestConfig({
      trustedHosts: [
        'https://preview.example.com:443',
        '*.build.example.com:443',
        'http://localhost:80',
      ],
    });
    for (const origin of [
      'https://preview.example.com',
      'https://one.build.example.com',
      'http://localhost',
    ]) {
      expect(isTrustedOrigin(config, origin)).toBe(true);
      expect(isTrustedOrigin(config, `${origin}:8443`)).toBe(false);
    }
  });

  it('verifies same-origin state-changing requests consistently', () => {
    const config = createTestConfig({
      baseURL: 'https://app.example.com',
      trustedHosts: ['auth.example.com'],
    });

    expect(
      verifySameOriginRequest(
        config,
        new Request('https://app.example.com/auth/logout', {
          method: 'POST',
          headers: { origin: 'https://app.example.com' },
        }),
      ),
    ).toBe(true);

    // Cross-site and null origin without same-origin fetch metadata rejected
    expect(
      verifySameOriginRequest(
        config,
        new Request('https://app.example.com/auth/logout', {
          method: 'POST',
          headers: { 'sec-fetch-site': 'cross-site' },
        }),
      ),
    ).toBe(false);
    expect(
      verifySameOriginRequest(
        config,
        new Request('https://app.example.com/auth/logout', {
          method: 'POST',
          headers: { origin: 'null' },
        }),
      ),
    ).toBe(false);
    // same-site without explicit trusted origin rejected
    expect(
      verifySameOriginRequest(
        config,
        new Request('https://app.example.com/auth/logout', {
          method: 'POST',
          headers: { 'sec-fetch-site': 'same-site' },
        }),
      ),
    ).toBe(false);
    // sec-fetch-site: none rejected for POST
    expect(
      verifySameOriginRequest(
        config,
        new Request('https://app.example.com/auth/logout', {
          method: 'POST',
          headers: { 'sec-fetch-site': 'none' },
        }),
      ),
    ).toBe(false);
    // Untrusted target host rejected
    expect(
      verifySameOriginRequest(
        config,
        new Request('https://evil.example.com/auth/logout', {
          method: 'POST',
          headers: { origin: 'https://evil.example.com' },
        }),
      ),
    ).toBe(false);
  });

  it('creates 303 redirects with private, no-store cache headers by default', () => {
    const response = redirect('https://app.example.com/next');

    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe(
      'https://app.example.com/next',
    );
    expect(response.headers.get('cache-control')).toBe(NO_STORE_CACHE_CONTROL);
  });

  it('rejects blob: URLs and embedded userinfo in toSafeRedirect', () => {
    const base = new URL('https://app.example.com');
    expect(
      toSafeRedirect('blob:https://app.example.com/1234', base),
    ).toBeUndefined();
    expect(
      toSafeRedirect('https://evil.com@app.example.com/path', base),
    ).toBeUndefined();
    expect(
      toSafeRedirect('https://user:pass@app.example.com/path', base),
    ).toBeUndefined();
  });

  it('canonicalizes ports, IPv6, and IDN trusted hosts while rejecting malformed patterns', () => {
    const config = createTestConfig({
      baseURL: 'https://app.example.com',
      trustedHosts: [
        'https://preview.example.com:0443',
        'http://[0:0:0:0:0:0:0:1]:3000',
        'https://bücher.example',
      ],
    });

    expect(isTrustedOrigin(config, 'https://preview.example.com')).toBe(true);
    expect(isTrustedOrigin(config, 'http://[::1]:3000')).toBe(true);
    expect(isTrustedOrigin(config, 'https://xn--bcher-kva.example')).toBe(true);
  });
});
