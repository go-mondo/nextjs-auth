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

function mockProvider(metadata: Record<string, string> = {}) {
  return {
    serverMetadata: () => ({
      issuer: 'https://id.example.com',
      authorization_endpoint: 'https://id.example.com/authorize',
      token_endpoint: 'https://id.example.com/token',
      ...metadata,
    }),
  };
}

describe('discoverOIDC', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.discovery.mockResolvedValue(mockProvider());
  });

  it('discovers the configured HTTPS issuer', async () => {
    const provider = mockProvider();
    mocks.discovery.mockResolvedValueOnce(provider);

    await expect(discoverOIDC(createTestConfig())).resolves.toBe(provider);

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

      const second = mockProvider();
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
    const provider = mockProvider();
    mocks.discovery
      .mockRejectedValueOnce(new Error('unreachable'))
      .mockResolvedValueOnce(provider);

    await expect(discoverOIDC(config)).rejects.toThrow('unreachable');
    await expect(discoverOIDC(config)).resolves.toBe(provider);
    expect(mocks.discovery).toHaveBeenCalledTimes(2);
  });

  it.each([
    'http://localhost:3001',
    'http://127.0.0.1:3001',
    'http://[::1]:3001',
  ])(
    'allows insecure HTTP only for parsed loopback issuer %s',
    async (issuerBaseURL) => {
      mocks.discovery.mockResolvedValueOnce(
        mockProvider({
          issuer: issuerBaseURL,
          authorization_endpoint: `${issuerBaseURL}/authorize`,
          token_endpoint: `${issuerBaseURL}/token`,
        }),
      );

      await discoverOIDC(createTestConfig({ issuerBaseURL }));

      expect(mocks.discovery).toHaveBeenCalledWith(
        new URL(issuerBaseURL),
        'client-id',
        'client-secret',
        undefined,
        {
          execute: [mocks.allowInsecureRequests],
        },
      );
    },
  );

  it('rejects non-loopback HTTP issuers even when "localhost" appears in host or query', async () => {
    const forgedConfig = {
      ...createTestConfig(),
      issuerBaseURL: 'http://localhost.evil.com',
    };

    await expect(discoverOIDC(forgedConfig)).rejects.toThrow(/https:\/\//);
    expect(mocks.discovery).not.toHaveBeenCalled();
  });

  it('rejects discovered non-HTTPS endpoints for an HTTPS issuer', async () => {
    mocks.discovery.mockResolvedValueOnce(
      mockProvider({
        token_endpoint: 'http://id.example.com/token',
      }),
    );

    await expect(discoverOIDC(createTestConfig())).rejects.toThrow(
      /token_endpoint must use https:\/\//,
    );
  });

  it('rejects discovered non-loopback HTTP endpoints for a local HTTP issuer', async () => {
    mocks.discovery.mockResolvedValueOnce(
      mockProvider({
        issuer: 'http://localhost:3001',
        token_endpoint: 'http://evil.example.com/token',
      }),
    );

    await expect(
      discoverOIDC(
        createTestConfig({ issuerBaseURL: 'http://localhost:3001' }),
      ),
    ).rejects.toThrow(/token_endpoint must use https:\/\//);
  });
});
