import { createHash } from 'node:crypto';
import type { Config } from '../config/types';

/**
 * Password map format expected by `iron-session`.
 *
 * Keys are positive integers used by `iron-session` / `iron-webcrypto` to
 * identify which secret sealed a cookie.
 */
export type Secrets = Record<number, string>;

/**
 * Resolved secret keyring separating the active sealing key from the full set
 * of keys accepted for unsealing during rotation.
 */
export type SecretKeyring = {
  /** Positive integer identifier for the active sealing secret. */
  activeId: number;

  /** Single-entry map passed to `sealData` so seals always use `activeId`. */
  active: Secrets;

  /** All configured secrets keyed by their stable identifiers for `unsealData`. */
  all: Secrets;
};

/**
 * Offset applied to derived secret identifiers so they never collide with
 * small explicit or legacy numeric keys.
 */
const DERIVED_ID_OFFSET = 100_000;
const POSITIVE_INTEGER_KEY_REGEX = /^[1-9]\d*$/;

/**
 * Derives a stable, deterministic positive integer identifier for a secret.
 *
 * Because the ID is derived from the secret value itself rather than its array
 * position, adding a new secret or retiring an old one never renumbers keys
 * that are still active.
 */
export function deriveSecretId(secret: string): number {
  const digest = createHash('sha256').update(secret).digest();
  // Read an unsigned 32-bit integer and offset it into a safe positive range.
  return digest.readUInt32BE(0) + DERIVED_ID_OFFSET;
}

/**
 * Converts configured secrets into a stable keyring used to seal and unseal
 * `iron-session` cookies.
 *
 * - For an explicit keyed secret map (`{ '2': newSecret, '1': oldSecret }`),
 *   keys are preserved as-is and the highest numeric key is used for sealing.
 * - For a single string or array (`[newSecret, oldSecret]`), each secret gets a
 *   deterministic identifier derived from its value, and the first secret in
 *   the array is always used for sealing.
 *
 * @param config - Validated auth configuration.
 */
export function getSecretKeyring(config: Config): SecretKeyring {
  if (isSecretMap(config.secret)) {
    const entries = Object.entries(config.secret);
    if (entries.length === 0) {
      throw new Error('At least one secret entry is required.');
    }

    const all: Secrets = Object.create(null);
    let activeId = -1;

    for (const [rawId, secret] of entries) {
      const id = Number(rawId);
      if (
        !POSITIVE_INTEGER_KEY_REGEX.test(rawId) ||
        !Number.isSafeInteger(id) ||
        id <= 0
      ) {
        throw new Error(
          `Invalid secret identifier "${rawId}": must be a positive safe integer.`,
        );
      }
      all[id] = secret;
      if (id > activeId) {
        activeId = id;
      }
    }

    const active: Secrets = Object.create(null);
    active[activeId] = all[activeId] as string;

    return {
      activeId,
      active,
      all,
    };
  }

  const secretsArray = Array.isArray(config.secret)
    ? config.secret
    : [config.secret];

  if (secretsArray.length === 0) {
    throw new Error('At least one secret entry is required.');
  }

  const all: Secrets = Object.create(null);
  let activeId = -1;

  for (const [index, secret] of secretsArray.entries()) {
    const id = deriveSecretId(secret);
    if (all[id] !== undefined && all[id] !== secret) {
      throw new Error(
        `Derived secret identifier collision (${id}); use an explicit keyed secret map instead.`,
      );
    }
    all[id] = secret;
    if (index === 0) {
      activeId = id;
    }
  }

  const active: Secrets = Object.create(null);
  active[activeId] = secretsArray[0] as string;

  return {
    activeId,
    active,
    all,
  };
}

/**
 * Converts configured secrets into the rotation map used to unseal
 * `iron-session` cookies.
 *
 * @param config - Validated auth configuration.
 */
export function getSecrets(config: Config): Secrets {
  return getSecretKeyring(config).all;
}

function isSecretMap(
  secret: Config['secret'],
): secret is Record<string, string> {
  return (
    typeof secret === 'object' && secret !== null && !Array.isArray(secret)
  );
}
