import { type SerializeOptions, serialize } from 'cookie';
import { sealData, unsealData } from 'iron-session';
import type { SecretKeyring, Secrets } from '../../crypto/secrets';
import type { CookieStore } from '../../http/cookies';

/** How long a seal is valid by default: `iron-session`'s default (14 days). */
export const SEAL_TTL_SECONDS = 14 * 24 * 3600;

/** A browser keeps a cookie of at most this many bytes, name, value and attributes together (RFC 6265 §6.1). */
export const COOKIE_LIMIT_BYTES = 4096;

/**
 * The most pieces a sealed value is split into, and so how far a read or a clear looks for them. The
 * {@link SESSION_COOKIE_HEADER_LIMIT_BYTES} budget refuses a session well before any part reaches it.
 */
export const MAX_PIECES = 10;

/**
 * The most bytes combined auth cookies (base session, touch overlay, refresh
 * overlay, and pending login transactions) may take in a request's `Cookie`
 * header. Leaves 2 KiB of headroom under Node's default 16 KiB HTTP header
 * limit for the request line and other headers.
 */
export const AUTH_COOKIE_HEADER_LIMIT_BYTES = 14 * 1024;

/**
 * The most bytes a base login's cookies (`Session`, `Authorization`,
 * `Authentication`, including any split pieces) may take in a request's
 * `Cookie` header. Matches the 12 KiB base session limit from v2.x so larger
 * OIDC token sets (such as 2 KB+ access and ID tokens) continue to succeed
 * while remaining safely under {@link AUTH_COOKIE_HEADER_LIMIT_BYTES}.
 */
export const SESSION_COOKIE_HEADER_LIMIT_BYTES = 12 * 1024;

/**
 * Fixed byte allowance reserved for the `sid`-bound `Touch` overlay cookie
 * written by sliding idle-expiry touches.
 */
export const TOUCH_COOKIE_HEADER_LIMIT_BYTES = 448;

/**
 * Maximum single-cookie byte allowance for the `sid`-bound `Refresh` overlay
 * cookie written by partial token refreshes (`updateAuthorization`). Sized to
 * cache typical JWT access tokens (up to ~2.4 KB) when combined cookie
 * headroom allows, degrading to rotation-only storage when headroom is tight.
 */
export const REFRESH_COOKIE_HEADER_LIMIT_BYTES = 3800;

/**
 * Combined byte allowance for pending login transaction cookies inside
 * {@link AUTH_COOKIE_HEADER_LIMIT_BYTES}. Dynamic headroom against existing
 * session cookies further bounds active transactions on every save.
 */
export const TRANSACTION_COOKIE_HEADER_LIMIT_BYTES = 4 * 1024;

/**
 * Cookie header allowance held back for a rotation-only `Refresh` overlay
 * (a rotated refresh token without its access token) that a session has not
 * written yet. Fits refresh tokens up to about 512 characters once sealed.
 */
export const REFRESH_ROTATION_RESERVE_BYTES = 1152;

/**
 * Cookie header allowance held back for a minimal login transaction cookie so
 * optional full access-token caching in a `Refresh` overlay cannot lock a
 * signed-in user out of starting a fresh login.
 */
export const LOGIN_TRANSACTION_RESERVE_BYTES = 960;

/**
 * Adds placeholder pairs for overlay (and optional transaction) cookies a
 * session will still need, so budget checks hold their room back.
 *
 * @param pairs - Cookies already in the request's `Cookie` header.
 * @param prefix - The session cookie name.
 * @param reserve - Which overlays/transactions to hold room for.
 */
export function withOverlayReserves(
  pairs: ReadonlyArray<{ name: string; value: string }>,
  prefix: string,
  reserve: {
    touch: boolean;
    refresh: boolean | number;
    transaction?: { name: string; bytes?: number };
  },
): Array<{ name: string; value: string }> {
  const result = [...pairs];
  const isSlot = (type: 'Touch' | 'Refresh', name: string) =>
    name === `${prefix}.${type}.0` || name === `${prefix}.${type}.1`;
  const missing = (type: 'Touch' | 'Refresh') =>
    !result.some(({ name, value }) => value.length > 0 && isSlot(type, name));
  const placeholder = (name: string, bytes: number) => ({
    name,
    value: 'x'.repeat(Math.max(1, bytes - name.length - 1)),
  });
  if (reserve.touch && missing('Touch')) {
    result.push(
      placeholder(`${prefix}.Touch.0`, TOUCH_COOKIE_HEADER_LIMIT_BYTES),
    );
  }
  const refreshReserveBytes =
    typeof reserve.refresh === 'number'
      ? reserve.refresh
      : reserve.refresh
        ? REFRESH_ROTATION_RESERVE_BYTES
        : 0;
  if (refreshReserveBytes > 0) {
    const existingRefreshIndex = result.findIndex(
      ({ name, value }) => value.length > 0 && isSlot('Refresh', name),
    );
    if (existingRefreshIndex === -1) {
      result.push(placeholder(`${prefix}.Refresh.0`, refreshReserveBytes));
    } else {
      const existing = result[existingRefreshIndex] as {
        name: string;
        value: string;
      };
      if (
        existing.name.length + 1 + existing.value.length <
        refreshReserveBytes
      ) {
        result[existingRefreshIndex] = placeholder(
          existing.name,
          refreshReserveBytes,
        );
      }
    }
  }
  if (reserve.transaction) {
    const txName = reserve.transaction.name;
    const hasTransaction = result.some(
      ({ name, value }) =>
        value.length > 0 && (name === txName || name.startsWith(`${txName}.`)),
    );
    if (!hasTransaction) {
      const txSlotName = `${txName}.0`;
      const txBytes = Math.max(
        reserve.transaction.bytes ?? LOGIN_TRANSACTION_RESERVE_BYTES,
        txSlotName.length + 1 + 740,
      );
      result.push(placeholder(txSlotName, txBytes));
    }
  }
  return result;
}

/** Include the previous per-login format for cleanup during upgrades. */
export function sessionOverlays(cookies: CookieStore, prefix: string) {
  const root = `${prefix}.`;
  const seen = new Map<string, { name: string; value: string }>();

  // Always probe the 4 fixed overlay slot names so stores without getAll()
  // still clean up and budget active overlays accurately.
  for (const suffix of ['Touch.0', 'Touch.1', 'Refresh.0', 'Refresh.1']) {
    const name = `${root}${suffix}`;
    const value = cookies.get(name)?.value;
    if (value) {
      seen.set(name, { name, value });
    }
  }

  for (const entry of cookies.getAll?.() ?? []) {
    if (
      entry.value &&
      entry.name.startsWith(root) &&
      /^(Touch|Refresh)\.(?:[01]|[A-Za-z0-9_-]{22})$/.test(
        entry.name.slice(root.length),
      ) &&
      !seen.has(entry.name)
    ) {
      seen.set(entry.name, entry);
    }
  }

  return [...seen.values()];
}

/** The first piece leads with the last piece's index and a `.`: one digit, since there are at most 10 pieces. */
const LAST_INDEX_PREFIX_LENGTH = 2;

/**
 * A sealed value's cookie writes, planned before any is made, so that a value that can't be stored leaves every
 * cookie as it was.
 */
export type SealedCookieWrites = Array<
  [name: string, value: string, options: SerializeOptions]
>;

/**
 * Cookies sealed as `iron-session` seals them, under `name` when the seal fits in one cookie and otherwise split
 * across `name.0`, `name.1` and so on (#33).
 */
export class SealedCookies {
  private readonly options: SerializeOptions;
  private readonly sealSecrets: Secrets;
  private readonly unsealSecrets: Secrets;
  private readonly ttl: number;

  constructor(
    secrets: Secrets | SecretKeyring,
    options: SerializeOptions,
    ttl = SEAL_TTL_SECONDS,
  ) {
    if (isKeyring(secrets)) {
      this.sealSecrets = secrets.active;
      this.unsealSecrets = secrets.all;
    } else {
      this.sealSecrets = secrets;
      this.unsealSecrets = secrets;
    }

    this.ttl = ttl;
    // `iron-session`'s own expiry, a minute short of the seal's, unless the caller set one.
    this.options = {
      maxAge: Math.floor(Math.max(0, ttl - 60)),
      ...options,
      httpOnly: true,
    };
  }

  /** Returns whether any cookie (whole or split piece) is present under `name`. */
  has(cookies: CookieStore, name: string): boolean {
    if (cookies.get(name)?.value) {
      return true;
    }
    return this.piecesHeld(cookies, name).length > 0;
  }

  /** The value sealed under `name`, or `undefined` when there's none or its seal is bad or expired. */
  async read<T>(cookies: CookieStore, name: string): Promise<T | undefined> {
    const seal = this.sealFrom(cookies, name);
    if (!seal) {
      return undefined;
    }
    return this.unseal<T>(seal);
  }

  async unseal<T>(seal: string): Promise<T | undefined> {
    try {
      const { data } = await unsealData<{ data?: T }>(seal, {
        password: this.unsealSecrets,
        ttl: this.ttl,
      });
      return data ?? undefined;
    } catch {
      return undefined;
    }
  }

  /**
   * The writes that store `data` under `name`, clearing whichever form `cookies` holds that they don't use.
   *
   * @throws When the cookie attributes leave no room for a chunk or the seal needs more than {@link MAX_PIECES} cookies.
   */
  async plan(
    cookies: CookieStore,
    name: string,
    data: unknown,
    planOptions?: { clearUnseenPieces?: boolean },
  ): Promise<SealedCookieWrites> {
    const seal = await sealData(
      { data },
      { password: this.sealSecrets, ttl: this.ttl },
    );
    const held = this.piecesHeld(cookies, name);
    const clearUnseen = planOptions?.clearUnseenPieces === true;

    if (this.size(name, seal) <= COOKIE_LIMIT_BYTES) {
      const pieceIndicesToClear = clearUnseen
        ? Array.from({ length: MAX_PIECES }, (_, index) => index)
        : held;
      return [
        [name, seal, this.options],
        ...this.clearing(
          pieceIndicesToClear.map((index) => piece(name, index)),
        ),
      ];
    }

    // Each piece's name is as long as the last one's at most, so every piece fits when the last one does. The first
    // piece also carries the last piece's index, so a read joins only pieces written together.
    const room =
      COOKIE_LIMIT_BYTES -
      this.size(piece(name, MAX_PIECES - 1), '') -
      LAST_INDEX_PREFIX_LENGTH;
    if (room <= 0) {
      throw new Error(
        `Invalid cookie chunk size (${room} bytes) for ${name}: cookie name and attributes exceed ${COOKIE_LIMIT_BYTES} bytes.`,
      );
    }

    const pieces: string[] = [];
    for (let start = 0; start < seal.length; start += room) {
      pieces.push(seal.slice(start, start + room));
    }
    if (pieces.length > MAX_PIECES) {
      throw new Error(
        `The sealed ${name} cookie needs ${pieces.length} cookies of ${COOKIE_LIMIT_BYTES} bytes, more than ${MAX_PIECES}.`,
      );
    }
    pieces[0] = `${pieces.length - 1}.${pieces[0]}`;

    const trailingIndicesToClear = clearUnseen
      ? Array.from(
          { length: MAX_PIECES - pieces.length },
          (_, offset) => pieces.length + offset,
        )
      : held.filter((index) => index >= pieces.length);

    return [
      ...pieces.map(
        (value, index) =>
          [piece(name, index), value, this.options] as SealedCookieWrites[0],
      ),
      // Always expire the unsuffixed cookie when writing chunks (and any unused
      // numbered slots on full login replacement): on a cross-site `form_post`
      // callback the browser omits existing `SameSite=Lax` cookies, so unseen
      // cookies from a prior session would otherwise shadow new chunks or bloat
      // the next Cookie header past server limits.
      ...this.clearing([
        name,
        ...trailingIndicesToClear.map((index) => piece(name, index)),
      ]),
    ];
  }

  /** The writes that clear `name` and every piece of it. */
  clear(
    cookies: CookieStore,
    name: string,
    clearOptions?: { clearUnseenPieces?: boolean },
  ): SealedCookieWrites {
    const indices =
      clearOptions?.clearUnseenPieces === true
        ? Array.from({ length: MAX_PIECES }, (_, index) => index)
        : this.piecesHeld(cookies, name);
    return this.clearing([name, ...indices.map((index) => piece(name, index))]);
  }

  private sealFrom(cookies: CookieStore, name: string): string | undefined {
    const whole = cookies.get(name)?.value;
    if (whole) {
      return whole;
    }
    // Read only as many pieces as the first one names: pieces past them may be left from another write.
    const first = /^(\d)\.(.+)$/.exec(cookies.get(piece(name, 0))?.value ?? '');
    if (!first) {
      return undefined;
    }
    const lastIndex = Number(first[1]);
    const values = [first[2] as string];
    for (let index = 1; index <= lastIndex; index++) {
      const value = cookies.get(piece(name, index))?.value;
      if (!value) {
        return undefined;
      }
      values.push(value);
    }
    return values.join('');
  }

  /**
   * The pieces of `name` that `cookies` holds, every one from `name.0` to the last possible: a piece the browser
   * dropped leaves a gap, and the pieces past it still have to be cleared.
   */
  private piecesHeld(cookies: CookieStore, name: string): number[] {
    const held: number[] = [];
    for (let index = 0; index < MAX_PIECES; index++) {
      if (cookies.get(piece(name, index))?.value) {
        held.push(index);
      }
    }
    return held;
  }

  private clearing(names: string[]): SealedCookieWrites {
    return names.map((name) => [name, '', { ...this.options, maxAge: 0 }]);
  }

  private size(name: string, value: string): number {
    return serialize(name, value, this.options).length;
  }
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

function piece(name: string, index: number): string {
  return `${name}.${index}`;
}

/** The bytes that `writes` add to a request's `Cookie` header once a browser holds them: `name=value`, `; ` apart. */
export function cookieHeaderBytes(writes: SealedCookieWrites): number {
  return cookiePairsHeaderBytes(
    writes
      .filter(([, value]) => value !== '')
      .map(([name, value]) => ({ name, value })),
  );
}

/** The bytes that `pairs` take in a request's `Cookie` header: `name=value`, `; ` apart. */
export function cookiePairsHeaderBytes(
  pairs: ReadonlyArray<{ name: string; value: string }>,
): number {
  const held = pairs.filter((pair) => pair.value.length > 0);
  return held.reduce(
    (total, pair, index) =>
      total + (index > 0 ? 2 : 0) + pair.name.length + 1 + pair.value.length,
    0,
  );
}
