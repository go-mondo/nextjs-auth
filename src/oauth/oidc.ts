import type { Configuration } from 'openid-client';
import type { Config } from '../config/types';

/** Discovered providers, one per auth configuration, so each route doesn't fetch the metadata again. */
const discovered = new WeakMap<Config, Promise<Configuration>>();

/**
 * Discovers the provider metadata and returns an `openid-client`
 * configuration for the current auth client.
 *
 * The result is shared by every request using `config`; a failed discovery
 * isn't kept, so the next request tries again.
 *
 * Localhost issuers are allowed to use insecure HTTP so local identity-provider
 * development remains possible.
 *
 * @param config - Validated auth configuration.
 */
export function discoverOIDC(config: Config): Promise<Configuration> {
  let provider = discovered.get(config);
  if (!provider) {
    provider = discover(config);
    discovered.set(config, provider);
    provider.catch(() => discovered.delete(config));
  }
  return provider;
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
