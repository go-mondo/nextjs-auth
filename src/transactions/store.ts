import { createHash, timingSafeEqual } from 'node:crypto';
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
  item: StoredTransaction;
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
 * Each login transaction is stored in an independently addressed cookie
 * (`${cookieName}.${txId}`) derived from `state`, so simultaneous login starts
 * across multiple tabs never overwrite each other's cookies. Sequential starts
 * prune expired cookies and cap active cookies at
 * {@link MAX_CONCURRENT_TRANSACTIONS}, and every write is bounded by
 * {@link COOKIE_LIMIT_BYTES}.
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
   * Saves a short-lived login transaction in its own sealed verification cookie
   * (`${cookieName}.${txId}`), pruning expired cookies and expiring the oldest
   * entries when sequential starts exceed {@link MAX_CONCURRENT_TRANSACTIONS}.
   *
   * @throws A 400 error if the serialized transaction cookie exceeds
   * {@link COOKIE_LIMIT_BYTES}.
   */
  async save(value: AuthVerification): Promise<void> {
    const now = epoch();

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

    const targetName = this.txCookieName(entry.state);
    const writeOptions: SerializeOptions = {
      ...this.cookieOptions,
      httpOnly: true,
      maxAge: this.ttl,
    };

    const envelope: TransactionEnvelope = {
      v: 1,
      purpose: 'Transaction',
      iss: this.issuer,
      cid: this.clientId,
      item: entry,
    };

    const sealed = await sealData(envelope, {
      password: this.sealSecrets,
      ttl: this.ttl,
    });

    const serializedBytes = serialize(targetName, sealed, writeOptions).length;
    if (serializedBytes > COOKIE_LIMIT_BYTES) {
      throw Object.assign(
        new Error(
          `The login transaction cookie needs ${serializedBytes} bytes, more than the ${COOKIE_LIMIT_BYTES}-byte browser limit.`,
        ),
        { status: 400, statusCode: 400 },
      );
    }

    // Prune expired cookies and cap sequential active cookies to MAX_CONCURRENT_TRANSACTIONS.
    const { active, invalidNames } = await this.scanTransactions(now);
    for (const badName of invalidNames) {
      if (badName !== targetName) {
        this.clearCookie(badName);
      }
    }

    const otherActive = active
      .filter((existing) => existing.name !== targetName)
      .sort((a, b) => a.item.expires_at - b.item.expires_at);

    const overflowCount =
      otherActive.length - (MAX_CONCURRENT_TRANSACTIONS - 1);
    for (let index = 0; index < overflowCount; index++) {
      const oldest = otherActive[index];
      if (oldest) {
        this.clearCookie(oldest.name);
      }
    }

    this.cookieStore.set(targetName, sealed, writeOptions);
  }

  /**
   * Non-destructively checks whether at least one valid, non-expired pending
   * login transaction is present in the verification cookies.
   */
  async hasActiveTransactions(): Promise<boolean> {
    const { active } = await this.scanTransactions(epoch());
    return active.length > 0;
  }

  /**
   * Consumes the pending transaction matching `state`.
   *
   * - When matched, removes ONLY that transaction's cookie so concurrent tabs
   *   are unaffected.
   * - When no valid transactions exist, clears any stale/expired verification
   *   cookies and returns `missing`.
   * - When other valid transactions exist but none match `state`, retains those
   *   active cookies and returns `mismatch`.
   */
  async consume(state: string): Promise<ConsumeTransactionResult> {
    const now = epoch();
    const targetName = this.txCookieName(state);
    const rawTarget = this.cookieStore.get(targetName)?.value;

    if (rawTarget) {
      const parsed = await this.unsealTransaction(rawTarget, now);
      this.clearCookie(targetName);
      if (parsed && safeEqual(parsed.state, state)) {
        return {
          status: 'ok',
          transaction: toAuthVerification(parsed),
        };
      }
    }

    const { active, invalidNames } = await this.scanTransactions(now);
    for (const badName of invalidNames) {
      if (badName !== targetName) {
        this.clearCookie(badName);
      }
    }

    const remainingActive = active.filter((entry) => entry.name !== targetName);
    if (remainingActive.length > 0) {
      return { status: 'mismatch' };
    }

    return { status: 'missing' };
  }

  /**
   * Reads and consumes the transaction matching `state`, or the most recent
   * active transaction when `state` is omitted.
   */
  async read(state?: string): Promise<AuthVerification | undefined> {
    if (state !== undefined) {
      const result = await this.consume(state);
      return result.status === 'ok' ? result.transaction : undefined;
    }

    const now = epoch();
    const { active, invalidNames } = await this.scanTransactions(now);
    for (const badName of invalidNames) {
      this.clearCookie(badName);
    }

    if (active.length === 0) {
      return undefined;
    }

    active.sort((a, b) => a.item.expires_at - b.item.expires_at);
    const latest = active.at(-1);
    if (!latest) {
      return undefined;
    }

    this.clearCookie(latest.name);
    return toAuthVerification(latest.item);
  }

  /** Clears all verification cookies (both addressed and base name). */
  destroy(): void {
    const names = new Set<string>([this.cookieName]);
    for (const { name } of this.getCandidateCookies()) {
      names.add(name);
    }
    for (const name of names) {
      this.clearCookie(name);
    }
  }

  private txCookieName(state: string): string {
    const id = createHash('sha256').update(state).digest('hex').slice(0, 12);
    return `${this.cookieName}.${id}`;
  }

  private getCandidateCookies(): Array<{ name: string; value: string }> {
    const prefix = `${this.cookieName}.`;

    if (typeof this.cookieStore.getAll === 'function') {
      return this.cookieStore
        .getAll()
        .filter(
          (entry) =>
            entry.value.length > 0 &&
            (entry.name === this.cookieName || entry.name.startsWith(prefix)),
        );
    }

    const base = this.cookieStore.get(this.cookieName);
    return base?.value ? [base] : [];
  }

  private async scanTransactions(now: number): Promise<{
    active: Array<{ name: string; item: StoredTransaction }>;
    invalidNames: string[];
  }> {
    const candidates = this.getCandidateCookies();
    const active: Array<{ name: string; item: StoredTransaction }> = [];
    const invalidNames: string[] = [];

    const results = await Promise.all(
      candidates.map(async (entry) => ({
        name: entry.name,
        item: await this.unsealTransaction(entry.value, now),
      })),
    );

    for (const result of results) {
      if (result.item) {
        active.push({ name: result.name, item: result.item });
      } else {
        invalidNames.push(result.name);
      }
    }

    return { active, invalidNames };
  }

  private async unsealTransaction(
    raw: string,
    now: number,
  ): Promise<StoredTransaction | undefined> {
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
        !envelope.item
      ) {
        return undefined;
      }

      const item = envelope.item;
      if (
        typeof item.code_verifier !== 'string' ||
        item.code_verifier.length === 0 ||
        typeof item.nonce !== 'string' ||
        item.nonce.length === 0 ||
        typeof item.state !== 'string' ||
        item.state.length === 0 ||
        typeof item.expires_at !== 'number' ||
        !Number.isFinite(item.expires_at) ||
        item.expires_at <= now
      ) {
        return undefined;
      }

      return item;
    } catch {
      return undefined;
    }
  }

  private clearCookie(name: string): void {
    this.cookieStore.set(name, '', {
      ...this.cookieOptions,
      httpOnly: true,
      maxAge: 0,
    });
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
