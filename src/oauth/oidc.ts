import type { Configuration } from 'openid-client';
import type { Config } from '../config/types';
import { isHttpsOrLoopbackUrl, isLoopbackHost } from '../http/url';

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

const ENDPOINT_FIELDS = [
  'issuer',
  'authorization_endpoint',
  'token_endpoint',
  'jwks_uri',
  'userinfo_endpoint',
  'revocation_endpoint',
  'end_session_endpoint',
] as const;

/**
 * Discovers the provider metadata and returns an `openid-client`
 * configuration for the current auth client.
 *
 * The result is shared by every request using `config` for ten minutes. If
 * discovering it again then fails, the provider discovered before is kept for
 * another minute; a failed first discovery isn't kept, so the next request
 * tries again.
 *
 * HTTPS is required for the issuer and all discovered endpoints, with an
 * explicit local-development exception restricted to parsed loopback hosts
 * (`localhost`, `127.0.0.1`, `[::1]`).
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
  const issuerUrl = new URL(config.issuerBaseURL);

  if (!isHttpsOrLoopbackUrl(issuerUrl)) {
    throw new Error(
      'OIDC issuerBaseURL must use https:// (http:// is allowed only for parsed loopback hosts).',
    );
  }

  const allowLoopbackHttp =
    issuerUrl.protocol === 'http:' && isLoopbackHost(issuerUrl.hostname);

  const configuration = await oidc.discovery(
    issuerUrl,
    config.clientId,
    config.clientSecret,
    undefined,
    allowLoopbackHttp
      ? {
          execute: [oidc.allowInsecureRequests],
        }
      : undefined,
  );

  validateDiscoveredEndpoints(configuration, allowLoopbackHttp);
  return configuration;
}

function validateDiscoveredEndpoints(
  configuration: Configuration,
  allowLoopbackHttp: boolean,
): void {
  const metadata = configuration.serverMetadata() as Record<string, unknown>;

  for (const field of ENDPOINT_FIELDS) {
    const value = metadata[field];
    if (typeof value !== 'string' || value.length === 0) {
      continue;
    }

    let endpoint: URL;
    try {
      endpoint = new URL(value);
    } catch {
      throw new Error(`Discovered OIDC ${field} is not a valid URL.`);
    }

    if (endpoint.username !== '' || endpoint.password !== '') {
      throw new Error(
        `Discovered OIDC ${field} must not include embedded credentials.`,
      );
    }

    if (endpoint.protocol === 'https:') {
      continue;
    }

    if (
      allowLoopbackHttp &&
      endpoint.protocol === 'http:' &&
      isLoopbackHost(endpoint.hostname)
    ) {
      continue;
    }

    throw new Error(
      `Discovered OIDC ${field} must use https:// (insecure endpoint rejected).`,
    );
  }
}
