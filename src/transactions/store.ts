import { type SerializeOptions, serialize } from 'cookie';
import { sealData, unsealData } from 'iron-session';
import type { Config } from '../config/types';
import { readUint32BE, sha256, timingSafeEqualStrings } from '../crypto/hash';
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
  sessionOverlays,
  withOverlayReserves,
  TRANSACTION_COOKIE_HEADER_LIMIT_BYTES,
} from '../session/stores/sealed-cookies';
import { epoch } from '../session/utils';

/** Maximum number of concurrent pending login transactions kept per browser. */
export const MAX_CONCURRENT_TRANSACTIONS = 3;

/**
 * Fixed per-slot Cookie header byte budget derived statically from
 * {@link TRANSACTION_COOKIE_HEADER_LIMIT_BYTES} after reserving space for
 * the base session and both generations of session overlays.
 */
export const MAX_TRANSACTION_SLOT_BYTES = Math.floor(
  (TRANSACTION_COOKIE_HEADER_LIMIT_BYTES -
    (MAX_CONCURRENT_TRANSACTIONS - 1) * 2) /
    MAX_CONCURRENT_TRANSACTIONS,
);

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

  /** Replacement session slots for callbacks without prior session cookies. */
  slots?: number;
  /** Distinguishes previous login slots without carrying credentials. */
  previousTag?: string;

  /** Epoch seconds when this login transaction expires. */
  expires_at?: number;
};

type StoredTransaction = AuthVerification & {
  expires_at: number;
  /** Compact placement and response mode fields keep the transaction budget unchanged. */
  s?: number;
  b?: string;
  m?: 'p' | 'q';
  /** Compact timestamp leaves room for slot metadata in the same byte budget. */
  ms?: number;
  /** Legacy transaction timestamp. */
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
      reserveTouchOverlay: config.session.idleDuration !== false,
    },
  );
}

export type TransactionStoreBinding = {
  ttl?: number;
  issuer?: string;
  clientId?: string;
  sessionCookieName?: string;
  /**
   * Hold back room for the session's sliding-expiry `Touch` overlay. Set
   * `false` when idle expiry is disabled and touches are never written.
   */
  reserveTouchOverlay?: boolean;
};

/**
 * Short-lived stateless store for PKCE, nonce, state, response mode, and
 * `returnTo` verification data.
 *
 * Transactions are stored in a fixed set of {@link MAX_CONCURRENT_TRANSACTIONS}
 * physical cookies (`${cookieName}.0` .. `.${MAX_CONCURRENT_TRANSACTIONS - 1}`),
 * each capped at {@link MAX_TRANSACTION_SLOT_BYTES} so all pending transactions
 * together never exceed {@link TRANSACTION_COOKIE_HEADER_LIMIT_BYTES} even when
 * overlapping with concurrent callbacks, touches, or refreshes.
 *
 * Sequential concurrent logins occupy free slots deterministically with no
 * collisions up to {@link MAX_CONCURRENT_TRANSACTIONS}. When multiple free
 * slots are available on an empty cookie jar, a slot is selected purely from
 * `sha256(state)` (zero cross-browser interference and 100% stateless across
 * workers; two simultaneous empty-jar starts share a 1/3 birthday collision
 * rate, in which case the overwritten tab receives `mismatch` and can retry).
 */
export class TransactionStore {
  private readonly sealSecrets: Secrets;
  private readonly unsealSecrets: Secrets;
  private readonly ttl: number;
  private readonly issuer: string;
  private readonly clientId: string;
  private readonly sessionCookieName?: string;
  private readonly reserveTouchOverlay: boolean;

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
    this.reserveTouchOverlay = binding.reserveTouchOverlay ?? true;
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
    const createdAtMs = Date.now();
    const sequence = ++saveSequence;

    const writeOptions: SerializeOptions = {
      ...this.cookieOptions,
      httpOnly: true,
      maxAge: this.ttl,
    };

    const existingSessionPairs = this.getExistingSessionCookies();
    // Keep room for the session's overlays that are not written yet, so
    // pending logins can't crowd out later touches or refresh rotations.
    // When that leaves no room for this login, fall back to the unreserved
    // budget: signing in replaces the session, and failing it locks the
    // user out.
    const reservedSessionPairs =
      this.withSessionOverlayReserves(existingSessionPairs);
    const budgets =
      reservedSessionPairs.length > existingSessionPairs.length
        ? [reservedSessionPairs, existingSessionPairs]
        : [existingSessionPairs];

    const probeSlotName = this.slotCookieName(0);
    const candidates = returnToCandidates(value.return_to);
    const sealedCache = new Map<
      number,
      { entry: StoredTransaction; sealed: string } | { error: Error }
    >();
    const getSealedCandidate = async (index: number) => {
      const cached = sealedCache.get(index);
      if (cached) {
        return cached;
      }

      const candidateReturnTo = candidates[index];
      const candidateEntry: StoredTransaction = {
        code_verifier: value.code_verifier,
        nonce: value.nonce,
        state: value.state,
        ...(value.max_age !== undefined ? { max_age: value.max_age } : {}),
        ...(candidateReturnTo !== undefined
          ? { return_to: candidateReturnTo }
          : {}),
        ...(value.slots === undefined
          ? { response_mode: value.response_mode }
          : {
              s: value.slots,
              b: value.previousTag,
              m:
                value.response_mode === 'form_post'
                  ? 'p'
                  : value.response_mode === 'query'
                    ? 'q'
                    : undefined,
            }),
        expires_at: value.expires_at ?? now + this.ttl,
        ms: createdAtMs,
        seq: sequence,
      };

      const envelope: TransactionEnvelope = {
        v: 1,
        purpose: 'Transaction',
        iss: this.issuer,
        cid: this.clientId,
        item: candidateEntry,
      };

      const candidateSealed = await sealData(envelope, {
        password: this.sealSecrets,
        ttl: this.ttl,
      });

      const serializedBytes = serialize(
        probeSlotName,
        candidateSealed,
        writeOptions,
      ).length;
      const outcome =
        serializedBytes > COOKIE_LIMIT_BYTES
          ? {
              error: Object.assign(
                new Error(
                  `The login transaction cookie needs ${serializedBytes} bytes, more than the ${COOKIE_LIMIT_BYTES}-byte browser limit.`,
                ),
                { status: 400, statusCode: 400 },
              ),
            }
          : { entry: candidateEntry, sealed: candidateSealed };
      sealedCache.set(index, outcome);
      return outcome;
    };

    let lastBudgetError: Error | undefined;
    let entry: StoredTransaction | undefined;
    let sealed: string | undefined;
    let sessionPairs = existingSessionPairs;
    budget: for (const pairs of budgets) {
      const sessionBytes = cookiePairsHeaderBytes(pairs);
      const dynamicHeadroom =
        AUTH_COOKIE_HEADER_LIMIT_BYTES -
        (sessionBytes > 0 ? sessionBytes + 2 : 0);
      // Cap total transaction cookies by BOTH the reserved transaction
      // allowance AND remaining headroom alongside any session cookies.
      const effectiveTxBudget = Math.min(
        TRANSACTION_COOKIE_HEADER_LIMIT_BYTES,
        dynamicHeadroom,
      );
      const dividedSlotBudget = Math.floor(
        (effectiveTxBudget - (MAX_CONCURRENT_TRANSACTIONS - 1) * 2) /
          MAX_CONCURRENT_TRANSACTIONS,
      );
      // Keep concurrent slots balanced when headroom allows, but when a large
      // session leaves room for fewer than 3 full slots, allow a single login
      // transaction up to effectiveTxBudget (older slots are evicted below).
      const perSlotBudget = Math.min(
        MAX_TRANSACTION_SLOT_BYTES,
        dividedSlotBudget >= 900 ? dividedSlotBudget : effectiveTxBudget,
      );

      for (let index = 0; index < candidates.length; index++) {
        const candidate = await getSealedCandidate(index);
        if ('error' in candidate) {
          lastBudgetError = candidate.error;
          continue;
        }
        const newTxCookieBytes =
          probeSlotName.length + 1 + candidate.sealed.length;
        if (perSlotBudget <= 0 || newTxCookieBytes > perSlotBudget) {
          lastBudgetError = Object.assign(
            new Error(
              `The login transaction cookie needs ${newTxCookieBytes} bytes, more than the ${Math.max(0, perSlotBudget)}-byte concurrent login allowance.`,
            ),
            { status: 400, statusCode: 400 },
          );
          continue;
        }

        const minCombinedBytes = cookiePairsHeaderBytes([
          ...pairs,
          { name: probeSlotName, value: candidate.sealed },
        ]);
        if (minCombinedBytes > AUTH_COOKIE_HEADER_LIMIT_BYTES) {
          lastBudgetError = Object.assign(
            new Error(
              `The login transaction cookie combined with existing session cookies needs ${minCombinedBytes} bytes of a request's Cookie header, more than ${AUTH_COOKIE_HEADER_LIMIT_BYTES}.`,
            ),
            { status: 400, statusCode: 400 },
          );
          continue;
        }

        entry = candidate.entry;
        sealed = candidate.sealed;
        sessionPairs = pairs;
        break budget;
      }
    }

    if (!entry || !sealed) {
      throw (
        lastBudgetError ??
        Object.assign(
          new Error('The login transaction cookie exceeds the allowed size.'),
          { status: 400, statusCode: 400 },
        )
      );
    }

    const { active, invalidNames } = await this.scanTransactions(now);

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
    let targetName: string;
    if (freeSlots.length === 1) {
      targetName = this.slotCookieName(freeSlots[0] as number);
    } else if (freeSlots.length > 1) {
      // Stateless deterministic slot selection derived solely from this login's
      // `state` and this browser's free slots — never a process-wide cursor —
      // so interleaved traffic from unrelated browsers cannot affect slot choice.
      const slotIndex =
        freeSlots[stateSlotBucket(entry.state, freeSlots.length)] ?? 0;
      targetName = this.slotCookieName(slotIndex);
    } else {
      // All physical slots are occupied: overwrite the oldest active slot.
      const oldest = [...occupiedSlots.values()].sort(compareTransactionAge)[0];
      targetName = oldest ? oldest.name : this.slotCookieName(0);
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

    // Prune oldest active numbered slots if existing cookies from a larger
    // allowance would still exceed the combined budget alongside this write.
    const otherActive = active
      .filter(
        (existing) =>
          existing.name !== targetName && existing.name !== this.cookieName,
      )
      .sort(compareTransactionAge);

    const newTxPair = { name: targetName, value: sealed };
    while (
      otherActive.length > 0 &&
      (cookiePairsHeaderBytes([...otherActive, newTxPair]) >
        TRANSACTION_COOKIE_HEADER_LIMIT_BYTES ||
        cookiePairsHeaderBytes([...sessionPairs, ...otherActive, newTxPair]) >
          AUTH_COOKIE_HEADER_LIMIT_BYTES)
    ) {
      const oldest = otherActive.shift();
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
    const { active, invalidNames } = await this.scanTransactions(now);

    for (const badName of invalidNames) {
      this.clearCookie(badName);
    }

    const matches = active.filter((entry) =>
      timingSafeEqualStrings(entry.item.state, state),
    );
    const firstMatch = matches[0];
    if (firstMatch) {
      for (const match of matches) {
        this.clearCookie(match.name);
      }
      return {
        status: 'ok',
        transaction: toAuthVerification(firstMatch.item),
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

  /**
   * Adds the room a signed-in session still needs for overlays it has not
   * written yet: a `Touch` overlay, and a rotation-only `Refresh` overlay when
   * the session holds authorization cookies.
   */
  private withSessionOverlayReserves(
    pairs: Array<{ name: string; value: string }>,
  ): Array<{ name: string; value: string }> {
    const prefix = this.sessionCookieName;
    if (!prefix || pairs.length === 0) {
      return pairs;
    }
    const isPart = (name: string, part: string) =>
      name === `${prefix}.${part}` || name.startsWith(`${prefix}.${part}.`);
    if (!pairs.some(({ name }) => isPart(name, 'Session'))) {
      return pairs;
    }
    return withOverlayReserves(pairs, prefix, {
      touch: this.reserveTouchOverlay,
      refresh: pairs.some(({ name }) => isPart(name, 'Authorization')),
    });
  }

  private getExistingSessionCookies(): Array<{ name: string; value: string }> {
    if (!this.sessionCookieName) {
      return [];
    }

    const pairs = sessionOverlays(this.cookieStore, this.sessionCookieName);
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

function stateSlotBucket(state: string, bucketCount: number): number {
  return readUint32BE(sha256(state)) % bucketCount;
}

function compareTransactionAge(
  a: { item: StoredTransaction },
  b: { item: StoredTransaction },
): number {
  return (
    a.item.expires_at - b.item.expires_at ||
    (a.item.ms ?? a.item.created_at_ms ?? 0) -
      (b.item.ms ?? b.item.created_at_ms ?? 0) ||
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
    slots: item.s ?? item.slots,
    previousTag: item.b,
    response_mode:
      item.m === 'p'
        ? 'form_post'
        : item.m === 'q'
          ? 'query'
          : item.response_mode,
    expires_at: item.expires_at,
  };
}

function returnToCandidates(
  returnTo: string | undefined,
): Array<string | undefined> {
  if (!returnTo) {
    return [returnTo];
  }

  const candidates: Array<string | undefined> = [returnTo];
  const pathOnly = stripQueryAndHash(returnTo);
  if (pathOnly && pathOnly !== returnTo) {
    candidates.push(pathOnly);
  }
  candidates.push(undefined);
  return candidates;
}

function stripQueryAndHash(target: string): string | undefined {
  const queryIndex = target.indexOf('?');
  const hashIndex = target.indexOf('#');
  const cutIndex =
    queryIndex === -1
      ? hashIndex
      : hashIndex === -1
        ? queryIndex
        : Math.min(queryIndex, hashIndex);
  if (cutIndex === -1) {
    return target;
  }
  return target.slice(0, cutIndex) || '/';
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
