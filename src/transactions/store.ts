import { randomBytes, timingSafeEqual } from 'node:crypto';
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
import {
  AUTH_COOKIE_HEADER_LIMIT_BYTES,
  COOKIE_LIMIT_BYTES,
  cookiePairsHeaderBytes,
  MAX_PIECES,
} from '../session/stores/sealed-cookies';
import { epoch } from '../session/utils';

/** Maximum number of concurrent pending login transactions kept per browser. */
export const MAX_CONCURRENT_TRANSACTIONS = 3;

/**
 * Minimum per-slot Cookie header allowance required to use independent
 * multi-tab transaction cookies for a given session snapshot. When existing
 * session cookies leave less than this per slot, every concurrent login from
 * that snapshot uses slot `0` (`${cookieName}.0`) so mixed-size overlapping
 * responses can never stack past the combined header budget.
 */
const MIN_MULTI_SLOT_PER_TX_BYTES = 1536;

/**
 * Monotonic in-process slot allocation cursor seeded randomly per process boot
 * so simultaneous login starts hitting the same instance pick distinct free
 * physical slots while independent instances still spread across slots.
 */
let slotAllocationCursor = randomBytes(4).readUInt32BE(0);
let saveSequence = 0;

const SLOT_INDICES = Array.from(
  { length: MAX_CONCURRENT_TRANSACTIONS },
  (_, index) => index,
);
const TX_SLOT_PATTERN = new RegExp(`^[0-${MAX_CONCURRENT_TRANSACTIONS - 1}]$`);
const SESSION_COOKIE_PARTS = [
  'Session',
  'Authorization',
  'Authentication',
] as const;

/**
 * Returns `true` when `name` is owned by a {@link TransactionStore} configured
 * with `cookieName`: either one of the bounded physical slot names
 * (`${cookieName}.0` .. `${cookieName}.${MAX_CONCURRENT_TRANSACTIONS - 1}`)
 * or the legacy unsuffixed base name (`cookieName`).
 */
export function isOwnedTransactionCookieName(
  name: string,
  cookieName: string,
): boolean {
  if (name === cookieName) {
    return true;
  }

  const prefix = `${cookieName}.`;
  if (!name.startsWith(prefix)) {
    return false;
  }

  return TX_SLOT_PATTERN.test(name.slice(prefix.length));
}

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
  created_at_ms?: number;
  seq?: number;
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
      sessionCookieName: config.session.name,
    },
  );
}

export type TransactionStoreBinding = {
  ttl?: number;
  issuer?: string;
  clientId?: string;
  sessionCookieName?: string;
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
  private readonly sessionCookieName?: string;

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
    this.sessionCookieName = binding.sessionCookieName;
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
      created_at_ms: Date.now(),
      seq: ++saveSequence,
    };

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

    const existingSessionPairs = this.getExistingSessionCookies();
    const existingSessionBytes = cookiePairsHeaderBytes(existingSessionPairs);
    const remainingHeadroom =
      AUTH_COOKIE_HEADER_LIMIT_BYTES -
      (existingSessionBytes > 0 ? existingSessionBytes + 2 : 0);
    const perSlotBudget = Math.floor(
      (remainingHeadroom - (MAX_CONCURRENT_TRANSACTIONS - 1) * 2) /
        MAX_CONCURRENT_TRANSACTIONS,
    );

    // Choose the storage layout strictly from capacity common to every
    // concurrent request reading this session snapshot (never from this
    // individual request's `return_to` size). All writes target ONLY the
    // bounded physical slots `${cookieName}.0`..`.2` (single-slot mode always
    // writes `.0`), making it impossible for overlapping waves to exceed
    // MAX_CONCURRENT_TRANSACTIONS cookies or AUTH_COOKIE_HEADER_LIMIT_BYTES.
    const useSharedSlot = perSlotBudget < MIN_MULTI_SLOT_PER_TX_BYTES;

    // Validate against the physical slot name length before touching any cookie.
    const probeSlotName = this.slotCookieName(0);
    const serializedBytes = serialize(
      probeSlotName,
      sealed,
      writeOptions,
    ).length;
    if (serializedBytes > COOKIE_LIMIT_BYTES) {
      throw Object.assign(
        new Error(
          `The login transaction cookie needs ${serializedBytes} bytes, more than the ${COOKIE_LIMIT_BYTES}-byte browser limit.`,
        ),
        { status: 400, statusCode: 400 },
      );
    }

    const newTxCookieBytes = probeSlotName.length + 1 + sealed.length;
    if (!useSharedSlot && newTxCookieBytes > perSlotBudget) {
      throw Object.assign(
        new Error(
          `The login transaction cookie needs ${newTxCookieBytes} bytes, more than the ${perSlotBudget}-byte concurrent login allowance for the current session.`,
        ),
        { status: 400, statusCode: 400 },
      );
    }

    const minCombinedBytes = cookiePairsHeaderBytes([
      ...existingSessionPairs,
      { name: probeSlotName, value: sealed },
    ]);
    if (minCombinedBytes > AUTH_COOKIE_HEADER_LIMIT_BYTES) {
      throw Object.assign(
        new Error(
          `The login transaction cookie combined with existing session cookies needs ${minCombinedBytes} bytes of a request's Cookie header, more than ${AUTH_COOKIE_HEADER_LIMIT_BYTES}.`,
        ),
        { status: 400, statusCode: 400 },
      );
    }

    const { active, invalidNames } = await this.scanTransactions(now);

    let targetName: string;
    if (useSharedSlot) {
      targetName = this.slotCookieName(0);
    } else {
      const occupiedSlots = new Map<
        number,
        { name: string; value: string; item: StoredTransaction }
      >();
      for (const existing of active) {
        const idx = this.slotIndexFromName(existing.name);
        if (idx !== undefined) {
          occupiedSlots.set(idx, existing);
        }
      }

      const freeSlots = SLOT_INDICES.filter((idx) => !occupiedSlots.has(idx));
      if (freeSlots.length === 1) {
        targetName = this.slotCookieName(freeSlots[0] as number);
      } else if (freeSlots.length > 1) {
        const chosen =
          freeSlots[slotAllocationCursor++ % freeSlots.length] ?? 0;
        targetName = this.slotCookieName(chosen);
      } else {
        // All physical slots are occupied: overwrite the oldest active slot.
        const oldest = [...occupiedSlots.values()].sort(
          compareTransactionAge,
        )[0];
        targetName = oldest ? oldest.name : this.slotCookieName(0);
      }
    }

    // Clear invalid/expired owned cookies and any legacy base cookie.
    for (const badName of invalidNames) {
      if (badName !== targetName) {
        this.clearCookie(badName);
      }
    }
    if (this.cookieStore.get(this.cookieName)?.value) {
      this.clearCookie(this.cookieName);
    }

    if (useSharedSlot) {
      // Single-slot mode: clear every other numbered slot so only `.0` exists.
      for (const idx of SLOT_INDICES) {
        const slotName = this.slotCookieName(idx);
        if (slotName !== targetName && this.cookieStore.get(slotName)?.value) {
          this.clearCookie(slotName);
        }
      }
    } else {
      // Prune oldest active numbered slots if existing larger cookies would
      // still exceed the combined budget alongside the new slot write.
      const otherActive = active
        .filter(
          (existing) =>
            existing.name !== targetName && existing.name !== this.cookieName,
        )
        .sort(compareTransactionAge);

      const newTxPair = { name: targetName, value: sealed };
      while (
        otherActive.length > 0 &&
        cookiePairsHeaderBytes([
          ...existingSessionPairs,
          ...otherActive,
          newTxPair,
        ]) > AUTH_COOKIE_HEADER_LIMIT_BYTES
      ) {
        const oldest = otherActive.shift();
        if (oldest) {
          this.clearCookie(oldest.name);
        }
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
    const { active, invalidNames } = await this.scanTransactions(now);

    for (const badName of invalidNames) {
      this.clearCookie(badName);
    }

    const matched = active.find((entry) => safeEqual(entry.item.state, state));
    if (matched) {
      this.clearCookie(matched.name);
      return {
        status: 'ok',
        transaction: toAuthVerification(matched.item),
      };
    }

    if (active.length > 0) {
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

    active.sort(compareTransactionAge);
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

  private slotCookieName(index: number): string {
    return `${this.cookieName}.${index}`;
  }

  private slotIndexFromName(name: string): number | undefined {
    const prefix = `${this.cookieName}.`;
    if (!name.startsWith(prefix)) {
      return undefined;
    }
    const suffix = name.slice(prefix.length);
    if (!TX_SLOT_PATTERN.test(suffix)) {
      return undefined;
    }
    return Number(suffix);
  }

  private getExistingSessionCookies(): Array<{ name: string; value: string }> {
    if (!this.sessionCookieName) {
      return [];
    }

    const pairs: Array<{ name: string; value: string }> = [];
    for (const part of SESSION_COOKIE_PARTS) {
      const base = `${this.sessionCookieName}.${part}`;
      const whole = this.cookieStore.get(base)?.value;
      if (whole) {
        pairs.push({ name: base, value: whole });
      }
      for (let index = 0; index < MAX_PIECES; index++) {
        const pieceName = `${base}.${index}`;
        const pieceValue = this.cookieStore.get(pieceName)?.value;
        if (pieceValue) {
          pairs.push({ name: pieceName, value: pieceValue });
        }
      }
    }
    return pairs;
  }

  private getCandidateCookies(): Array<{ name: string; value: string }> {
    const ownedNames = [
      ...SLOT_INDICES.map((idx) => this.slotCookieName(idx)),
      this.cookieName,
    ];
    const candidates: Array<{ name: string; value: string }> = [];
    for (const name of ownedNames) {
      const value = this.cookieStore.get(name)?.value;
      if (value) {
        candidates.push({ name, value });
      }
    }
    return candidates;
  }

  private async scanTransactions(now: number): Promise<{
    active: Array<{ name: string; value: string; item: StoredTransaction }>;
    invalidNames: string[];
  }> {
    const candidates = this.getCandidateCookies();
    const active: Array<{
      name: string;
      value: string;
      item: StoredTransaction;
    }> = [];
    const invalidNames: string[] = [];

    const results = await Promise.all(
      candidates.map(async (entry) => ({
        name: entry.name,
        value: entry.value,
        item: await this.unsealTransaction(entry.value, now),
      })),
    );

    for (const result of results) {
      if (result.item) {
        active.push({
          name: result.name,
          value: result.value,
          item: result.item,
        });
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

function compareTransactionAge(
  a: { item: StoredTransaction },
  b: { item: StoredTransaction },
): number {
  return (
    a.item.expires_at - b.item.expires_at ||
    (a.item.created_at_ms ?? 0) - (b.item.created_at_ms ?? 0) ||
    (a.item.seq ?? 0) - (b.item.seq ?? 0)
  );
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
