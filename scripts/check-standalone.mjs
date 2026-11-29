// Run from a clean consumer of the packed SDK to verify its published exports.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createAuthHandler } from '@go-mondo/nextjs-auth/server';

const require = createRequire(import.meta.url);
const sdk = createRequire(require.resolve('@go-mondo/nextjs-auth/server'));
for (const peer of ['next', 'react', '@tanstack/react-query']) {
  assert.throws(() => sdk.resolve(peer), { code: 'MODULE_NOT_FOUND' });
}

const commonjs = require('@go-mondo/nextjs-auth/server');
for (const create of [createAuthHandler, commonjs.createAuthHandler]) {
  const origin = 'https://app.example.test';
  const handle = create({
    baseURL: origin,
    issuerBaseURL: 'https://issuer.example.test',
    clientId: 'test',
    clientSecret: 'test',
    secret: 'standalone-package-test-configuration',
  });
  const session = await handle(new Request(new URL('/auth/session', origin)));
  assert.equal(session.status, 401);
  const logout = await handle(new Request(new URL('/auth/logout', origin)));
  assert.equal(logout.status, 307);
  assert.equal(logout.headers.getSetCookie().length, 3);
}
