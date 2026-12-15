import { type SerializeOptions, serialize } from 'cookie';
import { sealData, unsealData } from 'iron-session';
import type { Secrets } from '../../crypto/secrets';
import type { CookieStore } from '../../http/cookies';

/** How long a seal is valid: `iron-session`'s default, which these cookies have always used. */
export const SEAL_TTL_SECONDS = 14 * 24 * 3600;

/** A browser keeps a cookie of at most this many bytes, name, value and attributes together (RFC 6265 §6.1). */
export const COOKIE_LIMIT_BYTES = 4096;

/**
 * The most pieces a sealed value is split into. Ten pieces hold about 40 KB, far past any real session, and the
 * bound keeps a request's `Cookie` header within what servers and CDNs accept.
 */
export const MAX_PIECES = 10;

/**
 * A sealed value's cookie writes, planned before any is made, so that a value that can't be stored leaves every
 * cookie as it was.
 */
export type SealedCookieWrites = Array<
  [name: string, value: string, options: SerializeOptions]
>;

/**
 * Cookies sealed as `iron-session` seals them, under `name` when the seal fits in one cookie and otherwise split
 * across `name.0`, `name.1` and so on (#33). A value that fits is written exactly as `iron-session` wrote it, so
 * cookies already out keep reading.
 */
export class SealedCookies {
  private readonly options: SerializeOptions;

  constructor(
    private readonly secrets: Secrets,
    options: SerializeOptions,
  ) {
    // `iron-session`'s own expiry, a minute short of the seal's, unless the caller set one.
    this.options = {
      maxAge: SEAL_TTL_SECONDS - 60,
      ...options,
      httpOnly: true,
    };
  }

  /** The value sealed under `name`, or `undefined` when there's none or its seal is bad or expired. */
  async read<T>(cookies: CookieStore, name: string): Promise<T | undefined> {
    const seal = this.sealFrom(cookies, name);
    if (!seal) {
      return undefined;
    }
    const { data } = await unsealData<{ data?: T }>(seal, {
      password: this.secrets,
      ttl: SEAL_TTL_SECONDS,
    });
    return data ?? undefined;
  }

  /**
   * The writes that store `data` under `name`, clearing whichever form `cookies` holds that they don't use.
   *
   * @throws When the seal needs more than {@link MAX_PIECES} cookies.
   */
  async plan(
    cookies: CookieStore,
    name: string,
    data: unknown,
  ): Promise<SealedCookieWrites> {
    const seal = await sealData(
      { data },
      { password: this.secrets, ttl: SEAL_TTL_SECONDS },
    );
    const held = this.piecesHeld(cookies, name);

    if (this.size(name, seal) <= COOKIE_LIMIT_BYTES) {
      return [
        [name, seal, this.options],
        ...this.clearing(held.map((index) => piece(name, index))),
      ];
    }

    // Each piece's name is as long as the last one's at most, so every piece fits when the last one does.
    const room =
      COOKIE_LIMIT_BYTES - this.size(piece(name, MAX_PIECES - 1), '');
    const pieces: string[] = [];
    for (let start = 0; start < seal.length; start += room) {
      pieces.push(seal.slice(start, start + room));
    }
    if (pieces.length > MAX_PIECES) {
      throw new Error(
        `The sealed ${name} cookie needs ${pieces.length} cookies of ${COOKIE_LIMIT_BYTES} bytes, more than ${MAX_PIECES}.`,
      );
    }

    return [
      ...pieces.map(
        (value, index) =>
          [piece(name, index), value, this.options] as SealedCookieWrites[0],
      ),
      ...this.clearing([
        ...(cookies.get(name) ? [name] : []),
        ...held
          .filter((index) => index >= pieces.length)
          .map((index) => piece(name, index)),
      ]),
    ];
  }

  /** The writes that clear `name` and every piece of it. */
  clear(cookies: CookieStore, name: string): SealedCookieWrites {
    return this.clearing([
      name,
      ...this.piecesHeld(cookies, name).map((index) => piece(name, index)),
    ]);
  }

  private sealFrom(cookies: CookieStore, name: string): string | undefined {
    const whole = cookies.get(name)?.value;
    if (whole) {
      return whole;
    }
    const held = this.piecesHeld(cookies, name);
    if (held.length === 0) {
      return undefined;
    }
    return held
      .map((index) => cookies.get(piece(name, index))?.value ?? '')
      .join('');
  }

  /** The pieces of `name` that `cookies` holds, from `name.0` up to the first one missing. */
  private piecesHeld(cookies: CookieStore, name: string): number[] {
    const held: number[] = [];
    for (let index = 0; index < MAX_PIECES; index++) {
      if (!cookies.get(piece(name, index))?.value) {
        break;
      }
      held.push(index);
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

function piece(name: string, index: number): string {
  return `${name}.${index}`;
}
