// Run from a clean consumer of the packed SDK to verify its published exports.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { AuthError, ConfigError } from '@go-mondo/auth-js/errors';
import { createAuthHandler } from '@go-mondo/auth-js/server';
import { Session } from '@go-mondo/auth-js/session';

const require = createRequire(import.meta.url);
const sdk = createRequire(require.resolve('@go-mondo/auth-js/server'));
for (const peer of ['next', 'react', '@tanstack/react-query']) {
  assert.throws(() => sdk.resolve(peer), { code: 'MODULE_NOT_FOUND' });
}

// Verify cross-subpath instanceof works across ESM and CJS entry points.
const cjsErrors = require('@go-mondo/auth-js/errors');
const cjsServer = require('@go-mondo/auth-js/server');
const cjsSession = require('@go-mondo/auth-js/session');
assert.equal(typeof Session, 'function');
assert.equal(typeof cjsSession.Session, 'function');
assert.throws(
  () => createAuthHandler({}),
  (err) =>
    err instanceof ConfigError &&
    err instanceof AuthError &&
    err instanceof cjsErrors.ConfigError &&
    err instanceof cjsErrors.AuthError,
);
assert.throws(
  () => cjsServer.createAuthHandler({}),
  (err) =>
    err instanceof ConfigError &&
    err instanceof AuthError &&
    err instanceof cjsErrors.ConfigError &&
    err instanceof cjsErrors.AuthError,
);

// Supply discovery metadata locally while exercising the packaged OIDC import.
const issuer = 'https://issuer.example.test';
globalThis.fetch = async (url) => {
  assert.equal(String(url), `${issuer}/.well-known/openid-configuration`);
  return Response.json({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
  });
};

for (const create of [createAuthHandler, cjsServer.createAuthHandler]) {
  const origin = 'https://app.example.test';
  const handle = create({
    baseURL: origin,
    issuerBaseURL: issuer,
    clientId: 'test',
    clientSecret: 'test',
    secret: 'standalone-package-test-configuration',
  });
  const login = await handle(new Request(new URL('/auth/login', origin)));
  assert.equal(login.status, 303);
  assert.equal(login.headers.get('cache-control'), 'private, no-store');
  assert.equal(new URL(login.headers.get('location')).origin, issuer);
  const session = await handle(new Request(new URL('/auth/session', origin)));
  assert.equal(session.status, 401);
  assert.equal(session.headers.get('cache-control'), 'private, no-store');
  const logout = await handle(
    new Request(new URL('/auth/logout', origin), { method: 'POST' }),
  );
  assert.equal(logout.status, 303);
  assert.equal(logout.headers.get('cache-control'), 'private, no-store');
  // An anonymous logout clears the base cookies. There are no per-login overlays.
  assert.equal(logout.headers.getSetCookie().length, 3);
}
