import type { Configuration } from 'openid-client';
import type { Config } from '../config/types';

/**
 * Discovered providers, one per auth configuration, so each route doesn't fetch the metadata again. Each is kept for
 * {@link DISCOVERY_TTL_MS}, so a change to the provider's metadata (a new endpoint) is picked up without a restart.
 */
const discovered = new WeakMap<
  Config,
  { provider: Promise<Configuration>; expiresAt: number }
>();

const DISCOVERY_TTL_MS = 10 * 60 * 1_000;

/** How soon a provider kept after a failed rediscovery is discovered again. */
const DISCOVERY_RETRY_MS = 60 * 1_000;

/**
 * Discovers the provider metadata and returns an `openid-client`
 * configuration for the current auth client.
 *
 * The result is shared by every request using `config` for ten minutes. If
 * discovering it again then fails, the provider discovered before is kept for
 * another minute; a failed first discovery isn't kept, so the next request
 * tries again.
 *
 * Localhost issuers are allowed to use insecure HTTP so local identity-provider
 * development remains possible.
 *
 * @param config - Validated auth configuration.
 */
export function discoverOIDC(config: Config): Promise<Configuration> {
  const cached = discovered.get(config);
  if (cached && cached.expiresAt > Date.now()) return cached.provider;

  const entry = {
    provider: discover(config),
    expiresAt: Date.now() + DISCOVERY_TTL_MS,
  };
  if (cached) {
    // The provider discovered before still works: a brief outage at expiry shouldn't fail every route.
    entry.provider = entry.provider.catch(() => {
      entry.expiresAt = Date.now() + DISCOVERY_RETRY_MS;
      return cached.provider;
    });
  }
  discovered.set(config, entry);
  entry.provider.catch(() => {
    if (discovered.get(config) === entry) discovered.delete(config);
  });
  return entry.provider;
}

async function discover(config: Config): Promise<Configuration> {
  const oidc = await import('openid-client');
  const isLocalDevelopment =
    config.issuerBaseURL.includes('localhost') ||
    config.issuerBaseURL.includes('127.0.0.1');

  return await oidc.discovery(
    new URL(config.issuerBaseURL),
    config.clientId,
    config.clientSecret,
    undefined,
    isLocalDevelopment
      ? {
          execute: [oidc.allowInsecureRequests],
        }
      : undefined,
  );
}
