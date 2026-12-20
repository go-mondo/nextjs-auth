import { timingSafeEqual } from 'node:crypto';
import { type SerializeOptions, serialize } from 'cookie';
import { sealData, unsealData } from 'iron-session';
import type { Config } from '../config/types';
import {
  getSecretKeyring,
  type SecretKeyring,
  type Secrets,
} from '../crypto/secrets';
import type { CookieStore } from '../http/cookies';
import type { AuthorizationCodeParams } from '../oauth/types';
import { COOKIE_LIMIT_BYTES } from '../session/stores/sealed-cookies';
import { epoch } from '../session/utils';

/** Maximum number of concurrent pending login transactions kept per browser. */
export const MAX_CONCURRENT_TRANSACTIONS = 3;

export type AuthVerification = Pick<
  AuthorizationCodeParams,
  'nonce' | 'state' | 'max_age' | 'response_mode'
> & {
  /** PKCE verifier used during callback token exchange. */
  code_verifier: string;

  /** Application URL to redirect to after the callback succeeds. */
  return_to?: string;

  /** Epoch seconds when this login transaction expires. */
  expires_at?: number;
};

type StoredTransaction = AuthVerification & {
  expires_at: number;
};

type TransactionEnvelope = {
  v: 1;
  purpose: 'Transaction';
  iss: string;
  cid: string;
  items: StoredTransaction[];
};

export type ConsumeTransactionResult =
  | { status: 'ok'; transaction: AuthVerification }
  | { status: 'missing' }
  | { status: 'mismatch' };

/**
 * Creates the transaction store used during login and callback.
 *
 * Existing sessions are preserved until the replacement callback succeeds.
 *
 * @param config - Validated auth configuration.
 * @param cookieStore - Cookie store bound to the login or callback request.
 */
export function transactionStoreFactory(
  config: Config,
  cookieStore: CookieStore,
): TransactionStore {
  return new TransactionStore(
    getSecretKeyring(config),
    cookieStore,
    config.transaction.name,
    {
      ...config.transaction.cookie,
      httpOnly: true,
    },
    {
      ttl: config.transaction.ttl,
      issuer: config.issuerBaseURL,
      clientId: config.clientId,
    },
  );
}

export type TransactionStoreBinding = {
  ttl?: number;
  issuer?: string;
  clientId?: string;
};

/**
 * Short-lived store for PKCE, nonce, state, response mode, and `returnTo`
 * verification data.
 *
 * Supports bounded concurrent sign-ins (bounded by both entry count and
 * serialized cookie size) and enforces an explicit short lifetime on every
 * pending transaction without clearing an existing session.
 */
export class TransactionStore {
  private readonly sealSecrets: Secrets;
  private readonly unsealSecrets: Secrets;
  private readonly ttl: number;
  private readonly issuer: string;
  private readonly clientId: string;

  constructor(
    secrets: Secrets | SecretKeyring,
    private readonly cookieStore: CookieStore,
    private readonly cookieName: string,
    private readonly cookieOptions: SerializeOptions,
    binding: TransactionStoreBinding = {},
  ) {
    if (isKeyring(secrets)) {
      this.sealSecrets = secrets.active;
      this.unsealSecrets = secrets.all;
    } else {
      this.sealSecrets = secrets;
      this.unsealSecrets = secrets;
    }

    this.ttl = binding.ttl ?? 600;
    this.issuer = binding.issuer ?? '';
    this.clientId = binding.clientId ?? '';
  }

  /**
   * Saves a short-lived login transaction in the sealed verification cookie,
   * preserving up to {@link MAX_CONCURRENT_TRANSACTIONS} active concurrent
   * transactions, pruning expired or oldest entries so the serialized cookie
   * stays within {@link COOKIE_LIMIT_BYTES}.
   *
   * @throws A 400 error if even the newest transaction alone exceeds the browser
   * cookie size limit.
   */
  async save(value: AuthVerification): Promise<void> {
    const now = epoch();
    const existing = await this.loadActiveTransactions(now);

    const entry: StoredTransaction = {
      code_verifier: value.code_verifier,
      nonce: value.nonce,
      state: value.state,
      ...(value.max_age !== undefined ? { max_age: value.max_age } : {}),
      ...(value.return_to !== undefined ? { return_to: value.return_to } : {}),
      ...(value.response_mode !== undefined
        ? { response_mode: value.response_mode }
        : {}),
      expires_at: value.expires_at ?? now + this.ttl,
    };

    const next = [
      ...existing.filter((item) => item.state !== entry.state),
      entry,
    ].slice(-MAX_CONCURRENT_TRANSACTIONS);

    await this.writeEnvelope(next);
  }

  /**
   * Non-destructively checks whether at least one valid, non-expired pending
   * login transaction is present in the verification cookie.
   */
  async hasActiveTransactions(): Promise<boolean> {
    const active = await this.loadActiveTransactions(epoch());
    return active.length > 0;
  }

  /**
   * Consumes the pending transaction matching `state`.
   *
   * - When matched, removes that transaction and keeps any remaining valid
   *   concurrent transactions (or clears the cookie when none remain).
   * - When no valid transactions exist, clears any stale cookie and returns
   *   `missing`.
   * - When valid transactions exist but none match `state`, retains the active
   *   entries for unrelated tabs and returns `mismatch`.
   */
  async consume(state: string): Promise<ConsumeTransactionResult> {
    const now = epoch();
    const active = await this.loadActiveTransactions(now);

    if (active.length === 0) {
      this.destroy();
      return { status: 'missing' };
    }

    const matchedIndex = active.findIndex((item) =>
      safeEqual(item.state, state),
    );
    if (matchedIndex === -1) {
      return { status: 'mismatch' };
    }

    const matched = active[matchedIndex] as StoredTransaction;
    const remaining = active.filter((_, index) => index !== matchedIndex);

    if (remaining.length > 0) {
      await this.writeEnvelope(remaining);
    } else {
      this.destroy();
    }

    return {
      status: 'ok',
      transaction: toAuthVerification(matched),
    };
  }

  /**
   * Reads and consumes the most recent active transaction (or the transaction
   * matching `state` when supplied).
   */
  async read(state?: string): Promise<AuthVerification | undefined> {
    if (state !== undefined) {
      const result = await this.consume(state);
      return result.status === 'ok' ? result.transaction : undefined;
    }

    const now = epoch();
    const active = await this.loadActiveTransactions(now);
    this.destroy();

    const latest = active.at(-1);
    return latest ? toAuthVerification(latest) : undefined;
  }

  /** Clears the transaction verification cookie. */
  destroy(): void {
    this.cookieStore.set(this.cookieName, '', {
      ...this.cookieOptions,
      httpOnly: true,
      maxAge: 0,
    });
  }

  private async loadActiveTransactions(
    now: number,
  ): Promise<StoredTransaction[]> {
    const raw = this.cookieStore.get(this.cookieName)?.value;
    if (!raw) {
      return [];
    }

    try {
      const envelope = await unsealData<TransactionEnvelope>(raw, {
        password: this.unsealSecrets,
        ttl: this.ttl,
      });

      if (
        envelope?.v !== 1 ||
        envelope.purpose !== 'Transaction' ||
        envelope.iss !== this.issuer ||
        envelope.cid !== this.clientId ||
        !Array.isArray(envelope.items)
      ) {
        return [];
      }

      return envelope.items.filter(
        (item): item is StoredTransaction =>
          Boolean(item) &&
          typeof item.code_verifier === 'string' &&
          item.code_verifier.length > 0 &&
          typeof item.nonce === 'string' &&
          item.nonce.length > 0 &&
          typeof item.state === 'string' &&
          item.state.length > 0 &&
          typeof item.expires_at === 'number' &&
          Number.isFinite(item.expires_at) &&
          item.expires_at > now,
      );
    } catch {
      return [];
    }
  }

  private async writeEnvelope(items: StoredTransaction[]): Promise<void> {
    const writeOptions: SerializeOptions = {
      ...this.cookieOptions,
      httpOnly: true,
      maxAge: this.ttl,
    };

    let candidate = [...items];
    while (candidate.length > 0) {
      const envelope: TransactionEnvelope = {
        v: 1,
        purpose: 'Transaction',
        iss: this.issuer,
        cid: this.clientId,
        items: candidate,
      };

      const sealed = await sealData(envelope, {
        password: this.sealSecrets,
        ttl: this.ttl,
      });

      const serializedBytes = serialize(
        this.cookieName,
        sealed,
        writeOptions,
      ).length;

      if (serializedBytes <= COOKIE_LIMIT_BYTES) {
        this.cookieStore.set(this.cookieName, sealed, writeOptions);
        return;
      }

      if (candidate.length === 1) {
        throw Object.assign(
          new Error(
            `The login transaction cookie needs ${serializedBytes} bytes, more than the ${COOKIE_LIMIT_BYTES}-byte browser limit.`,
          ),
          { status: 400, statusCode: 400 },
        );
      }

      // Drop the oldest pending transaction until the serialized cookie fits.
      candidate = candidate.slice(1);
    }
  }
}

function toAuthVerification(item: StoredTransaction): AuthVerification {
  return {
    code_verifier: item.code_verifier,
    nonce: item.nonce,
    state: item.state,
    max_age: item.max_age,
    return_to: item.return_to,
    response_mode: item.response_mode,
    expires_at: item.expires_at,
  };
}

function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function isKeyring(value: Secrets | SecretKeyring): value is SecretKeyring {
  return (
    typeof value === 'object' &&
    value !== null &&
    'active' in value &&
    'all' in value &&
    'activeId' in value
  );
}
