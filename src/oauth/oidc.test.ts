import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createTestConfig } from '../test-utils';

const mocks = vi.hoisted(() => ({
  allowInsecureRequests: Symbol('allowInsecureRequests'),
  discovery: vi.fn(),
}));

vi.mock('openid-client', () => ({
  allowInsecureRequests: mocks.allowInsecureRequests,
  discovery: mocks.discovery,
}));

const { discoverOIDC } = await import('./oidc');

describe('discoverOIDC', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.discovery.mockResolvedValue({ issuer: 'https://id.example.com' });
  });

  it('discovers the configured issuer', async () => {
    await expect(discoverOIDC(createTestConfig())).resolves.toEqual({
      issuer: 'https://id.example.com',
    });

    expect(mocks.discovery).toHaveBeenCalledWith(
      new URL('https://id.example.com'),
      'client-id',
      'client-secret',
      undefined,
      undefined,
    );
  });

  it('discovers each configuration once', async () => {
    const config = createTestConfig();

    const first = await discoverOIDC(config);
    const second = await discoverOIDC(config);

    expect(second).toBe(first);
    expect(mocks.discovery).toHaveBeenCalledTimes(1);
  });

  it('discovers again once the discovery is ten minutes old', async () => {
    vi.useFakeTimers();
    try {
      const config = createTestConfig();

      await discoverOIDC(config);
      vi.advanceTimersByTime(10 * 60 * 1_000 - 1);
      await discoverOIDC(config);
      expect(mocks.discovery).toHaveBeenCalledTimes(1);

      vi.advanceTimersByTime(1);
      await discoverOIDC(config);
      expect(mocks.discovery).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it('keeps the provider discovered before when discovering it again fails, trying again a minute later', async () => {
    vi.useFakeTimers();
    try {
      const config = createTestConfig();
      const first = await discoverOIDC(config);

      vi.advanceTimersByTime(10 * 60 * 1_000);
      mocks.discovery.mockRejectedValueOnce(new Error('unreachable'));
      await expect(discoverOIDC(config)).resolves.toBe(first);
      expect(mocks.discovery).toHaveBeenCalledTimes(2);

      vi.advanceTimersByTime(60 * 1_000 - 1);
      await expect(discoverOIDC(config)).resolves.toBe(first);
      expect(mocks.discovery).toHaveBeenCalledTimes(2);

      const second = { issuer: 'https://id.example.com', fresh: true };
      mocks.discovery.mockResolvedValueOnce(second);
      vi.advanceTimersByTime(1);
      await expect(discoverOIDC(config)).resolves.toBe(second);
      expect(mocks.discovery).toHaveBeenCalledTimes(3);
    } finally {
      vi.useRealTimers();
    }
  });

  it('discovers again after a failed discovery', async () => {
    const config = createTestConfig();
    mocks.discovery.mockRejectedValueOnce(new Error('unreachable'));

    await expect(discoverOIDC(config)).rejects.toThrow('unreachable');
    await expect(discoverOIDC(config)).resolves.toEqual({
      issuer: 'https://id.example.com',
    });
    expect(mocks.discovery).toHaveBeenCalledTimes(2);
  });

  it('allows insecure requests for localhost issuers', async () => {
    await discoverOIDC(
      createTestConfig({ issuerBaseURL: 'http://localhost:3001' }),
    );

    expect(mocks.discovery).toHaveBeenCalledWith(
      new URL('http://localhost:3001'),
      'client-id',
      'client-secret',
      undefined,
      {
        execute: [mocks.allowInsecureRequests],
      },
    );
  });
});
