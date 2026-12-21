import { createHash, randomUUID } from 'node:crypto';
import type { Config } from '../../config/types';
import { getSecretKeyring } from '../../crypto/secrets';
import type { CookieProvider, CookieStore } from '../../http/cookies';
import { MAX_CONCURRENT_TRANSACTIONS } from '../../transactions/store';
import { Session } from '../model';
import type {
  Claims,
  SessionAuthentication,
  SessionAuthorization,
  SessionInterface,
} from '../types';
import { AbstractSessionStore } from './abstract-store';
import {
  AUTH_COOKIE_HEADER_LIMIT_BYTES,
  cookieHeaderBytes,
  cookiePairsHeaderBytes,
  MAX_PIECES,
  REFRESH_COOKIE_HEADER_LIMIT_BYTES,
  SESSION_COOKIE_HEADER_LIMIT_BYTES,
  SealedCookies,
  sessionOverlays,
  type SealedCookieWrites,
  TOUCH_COOKIE_HEADER_LIMIT_BYTES,
} from './sealed-cookies';
import type { SessionStoreInterface } from './types';

type BaseCookieType = 'Session' | 'Authorization' | 'Authentication';
type OverlayCookieType = 'Touch' | 'Refresh';
type CookieType = BaseCookieType | OverlayCookieType;

const BASE_COOKIE_TYPES: readonly BaseCookieType[] = [
  'Session',
  'Authorization',
  'Authentication',
];

const OVERLAY_COOKIE_TYPES: readonly OverlayCookieType[] = ['Touch', 'Refresh'];

type ExpectedParts = {
  authorization: boolean;
  authentication: boolean;
};

type StoredSessionPart<UserClaims extends Claims> =
  SessionInterface<UserClaims> & {
    extensions?: Record<string, unknown>;
  };

type StoredTouchOverlay = [updatedAt: number, expiresAt: number];
// When a grant cannot be cached in full, retain the rotation and only
// reuse the original access token if this grant left it unchanged.
type Rotation = { token: string; reuseBase?: true };
type StoredRefreshOverlay = SessionAuthorization | Rotation;
type Overlay<T> = { b: string; d: T };

type SealedPartEnvelope<T> = {
  v: 1;
  sid: string;
  part: CookieType;
  iss: string;
  cid: string;
  parts?: ExpectedParts;
  data: T;
};

/**
 * Creates the default stateless session store.
 *
 * @param config - Validated auth configuration.
 * @param cookies - Cookie access for this operation.
 */
export function sessionStoreFactory<UserClaims extends Claims>(
  config: Config,
  cookies: CookieProvider,
): SessionStoreInterface<UserClaims> {
  return new NewStatelessSessionStore(config, cookies);
}

/**
 * Stateless session store backed by three base sealed cookies (`Session`,
 * `Authorization`, `Authentication`) plus two `sid`-bound overlay cookies
 * (`Touch` and `Refresh`) for partial updates.
 *
 * Isolating `_touch()` and `updateAuthorization()` into `sid`-bound overlays
 * prevents a delayed touch or token refresh from a prior login from overwriting
 * a replacement login's base cookies, while keeping base mixed-`sid` tampering
 * strictly rejected and capping all four cookie classes statically within
 * {@link AUTH_COOKIE_HEADER_LIMIT_BYTES}.
 */
export class NewStatelessSessionStore<
  UserClaims extends Claims,
> extends AbstractSessionStore<UserClaims> {
  private readonly cookieName: string;
  private readonly sealed: SealedCookies;

  constructor(
    config: Config,
    private readonly cookieStore: CookieProvider,
  ) {
    super(config);

    this.cookieName = config.session.name;
    // Align cookie lifetime with the configured bounded absolute duration.
    const sealTtl = config.session.absoluteDuration + 60;
    this.sealed = new SealedCookies(
      getSecretKeyring(config),
      config.session.cookie,
      sealTtl,
    );
  }

  async _get(): Promise<Session<UserClaims> | undefined> {
    const cookies = await this.cookieStore();
    const sessionName = this.name('Session');
    const authzName = this.name('Authorization');
    const authnName = this.name('Authentication');
    const hasAuthz = this.sealed.has(cookies, authzName);
    const hasAuthn = this.sealed.has(cookies, authnName);
    const [sessionEnv, authorizationEnv, authenticationEnv] = await Promise.all(
      [
        this.sealed.read<SealedPartEnvelope<StoredSessionPart<UserClaims>>>(
          cookies,
          sessionName,
        ),
        hasAuthz
          ? this.sealed.read<SealedPartEnvelope<SessionAuthorization>>(
              cookies,
              authzName,
            )
          : Promise.resolve(undefined),
        hasAuthn
          ? this.sealed.read<SealedPartEnvelope<SessionAuthentication>>(
              cookies,
              authnName,
            )
          : Promise.resolve(undefined),
      ],
    );

    if (!this.isValidEnvelope(sessionEnv, 'Session') || !sessionEnv.parts) {
      return undefined;
    }

    const { sid, parts } = sessionEnv;

    let authorization: SessionAuthorization | undefined;
    if (parts.authorization) {
      if (
        !hasAuthz ||
        !this.isValidEnvelope(authorizationEnv, 'Authorization', sid) ||
        !authorizationEnv.data
      ) {
        return undefined;
      }
      authorization = authorizationEnv.data;
    } else if (hasAuthz) {
      // Unexpected authorization cookie present alongside a session that expects none.
      return undefined;
    }

    let authentication: SessionAuthentication | undefined;
    if (parts.authentication) {
      if (
        !hasAuthn ||
        !this.isValidEnvelope(authenticationEnv, 'Authentication', sid) ||
        !authenticationEnv.data
      ) {
        return undefined;
      }
      authentication = authenticationEnv.data;
    } else if (hasAuthn) {
      // Unexpected authentication cookie present alongside a session that expects none.
      return undefined;
    }

    const [touch, refresh] = await Promise.all([
      this.readOverlay<StoredTouchOverlay>(cookies, 'Touch', sid),
      this.readOverlay<StoredRefreshOverlay>(cookies, 'Refresh', sid),
    ]);
    let { updatedAt, expiresAt } = sessionEnv.data;
    if (touch && touch[0] >= updatedAt) {
      [updatedAt, expiresAt] = touch;
    }
    if (authorization && refresh) {
      if ('token' in refresh) {
        authorization = refresh.reuseBase
          ? { ...authorization, refreshToken: refresh.token }
          : { accessToken: '', expiresAt: 0, refreshToken: refresh.token };
      } else {
        authorization = refresh;
      }
    }

    return new Session({
      ...sessionEnv.data,
      updatedAt,
      expiresAt,
      authorization,
      authentication,
      sid,
    });
  }

  async _set(payload: Session<UserClaims>): Promise<void> {
    // Seal and plan all base parts (and clear stale overlays) before publishing any cookie.
    const cookies = await this.cookieStore();
    const sid = payload.sid || randomUUID();
    payload.sid = sid;

    const {
      user,
      issuedAt,
      updatedAt,
      expiresAt,
      authorization,
      authentication,
      extensions,
    } = payload;

    const partsMeta: ExpectedParts = {
      authorization: Boolean(authorization),
      authentication: Boolean(authentication),
    };

    const sessionData: StoredSessionPart<UserClaims> = {
      user,
      issuedAt,
      updatedAt,
      expiresAt,
      ...(extensions && Object.keys(extensions).length > 0
        ? { extensions }
        : {}),
    };

    const [sessionWrites, authzWrites, authnWrites] = await Promise.all([
      this.sealed.plan(
        cookies,
        this.name('Session'),
        this.wrap('Session', sid, sessionData, partsMeta),
        { clearUnseenPieces: true },
      ),
      authorization
        ? this.sealed.plan(
            cookies,
            this.name('Authorization'),
            this.wrap('Authorization', sid, authorization),
            { clearUnseenPieces: true },
          )
        : Promise.resolve(
            this.sealed.clear(cookies, this.name('Authorization'), {
              clearUnseenPieces: true,
            }),
          ),
      authentication
        ? this.sealed.plan(
            cookies,
            this.name('Authentication'),
            this.wrap('Authentication', sid, authentication),
            { clearUnseenPieces: true },
          )
        : Promise.resolve(
            this.sealed.clear(cookies, this.name('Authentication'), {
              clearUnseenPieces: true,
            }),
          ),
    ]);

    const baseWrites = [...sessionWrites, ...authzWrites, ...authnWrites];
    this.assertBaseSessionBudget(cookies, baseWrites);
    // Reject an unusable configuration before replacing a working session.
    if (this.config.session.idleDuration !== false) {
      await this.planOverlay(cookies, 'Touch', sid, [updatedAt, expiresAt]);
    }
    if (authorization?.refreshToken) {
      await this.planOverlay(cookies, 'Refresh', sid, {
        token: authorization.refreshToken,
        reuseBase: true,
      });
    }
    this.write(cookies, [...baseWrites, ...this.staleOverlays(cookies)]);
  }

  protected override async _touch(payload: Session<UserClaims>): Promise<void> {
    if (!payload.sid) return this._set(payload);
    const cookies = await this.cookieStore();
    const writes = await this.planOverlay(cookies, 'Touch', payload.sid, [
      payload.updatedAt,
      payload.expiresAt,
    ]);
    this.writeOverlay(cookies, 'Touch', payload.sid, writes);
  }

  async updateAuthorization(payload: Session<UserClaims>): Promise<void> {
    const cookies = await this.cookieStore();
    if (
      !payload.sid ||
      !payload.authorization ||
      !this.sealed.has(cookies, this.name('Authorization'))
    ) {
      return this.set(payload);
    }
    const writes = await this.planOverlay(
      cookies,
      'Refresh',
      payload.sid,
      payload.authorization,
    );
    this.writeOverlay(cookies, 'Refresh', payload.sid, writes);
  }

  async _delete(): Promise<void> {
    const cookies = await this.cookieStore();
    this.write(cookies, [
      ...BASE_COOKIE_TYPES.flatMap((type) =>
        this.sealed.clear(cookies, this.name(type)),
      ),
      ...this.staleOverlays(cookies),
    ]);
  }

  // Bind the cookie name and sealed value to this exact login and purpose.
  // A late Set-Cookie for a different sid cannot overwrite the current update.
  private overlayKey(type: OverlayCookieType, sid: string) {
    const binding = createHash('sha256')
      .update(
        JSON.stringify([
          this.config.issuerBaseURL,
          this.config.clientId,
          type,
          sid,
        ]),
      )
      .digest('base64url');
    return { name: `${this.name(type)}.${binding.slice(0, 22)}`, binding };
  }

  private async readOverlay<T>(
    cookies: CookieStore,
    type: OverlayCookieType,
    sid: string,
  ): Promise<T | undefined> {
    const { name, binding } = this.overlayKey(type, sid);
    const overlay = await this.sealed.read<Overlay<T>>(cookies, name);
    return overlay?.b === binding ? overlay.d : undefined;
  }

  private async planOverlay(
    cookies: CookieStore,
    type: OverlayCookieType,
    sid: string,
    data: StoredTouchOverlay | StoredRefreshOverlay,
  ): Promise<SealedCookieWrites> {
    const { name, binding } = this.overlayKey(type, sid);
    const limit =
      type === 'Touch'
        ? TOUCH_COOKIE_HEADER_LIMIT_BYTES
        : REFRESH_COOKIE_HEADER_LIMIT_BYTES;
    const plan = (value: typeof data) =>
      this.sealed.plan(cookies, name, { b: binding, d: value });
    // Skip sealing a full grant that is already larger than the budget.
    // A resource grant may rotate credentials while keeping the sign-in token.
    let writes: SealedCookieWrites;
    if ('accessToken' in data && data.refreshToken) {
      if (JSON.stringify(data).length <= limit) {
        const full = await plan(data);
        if (cookieHeaderBytes(full) <= limit) return full;
      }
      const base = await this.sealed.read<
        SealedPartEnvelope<SessionAuthorization>
      >(cookies, this.name('Authorization'));
      const reuseBase =
        this.isValidEnvelope(base, 'Authorization', sid) &&
        data.accessToken === base.data.accessToken &&
        data.expiresAt === base.data.expiresAt &&
        data.scope === base.data.scope &&
        data.type === base.data.type;
      writes = await plan(
        reuseBase
          ? { token: data.refreshToken, reuseBase: true }
          : { token: data.refreshToken },
      );
    } else {
      writes = await plan(data);
    }
    const bytes = cookieHeaderBytes(writes);
    if (bytes > limit) {
      throw new Error(
        `The session's ${type} cookie needs ${bytes} bytes of a request's Cookie header, more than ${limit}.`,
      );
    }
    return writes;
  }

  // Prune only names seen in this request. In particular a delayed response
  // cannot clear a future login's overlays, which it has never seen.
  private staleOverlays(
    cookies: CookieStore,
    sid?: string,
  ): SealedCookieWrites {
    const keep = new Set(
      sid
        ? OVERLAY_COOKIE_TYPES.map((type) => this.overlayKey(type, sid).name)
        : [],
    );
    return sessionOverlays(cookies, this.cookieName)
      .filter(({ name }) => !keep.has(name))
      .flatMap(({ name }) => this.sealed.clear(cookies, name));
  }

  private writeOverlay(
    cookies: CookieStore,
    type: OverlayCookieType,
    sid: string,
    writes: SealedCookieWrites,
  ) {
    const other = type === 'Touch' ? 'Refresh' : 'Touch';
    const retained = cookies.get(this.overlayKey(other, sid).name);
    this.assertOverlayCombinedBudget(cookies, writes, retained);
    this.write(cookies, [...this.staleOverlays(cookies, sid), ...writes]);
  }

  private wrap<T>(
    part: CookieType,
    sid: string,
    data: T,
    parts?: ExpectedParts,
  ): SealedPartEnvelope<T> {
    return {
      v: 1,
      sid,
      part,
      iss: this.config.issuerBaseURL,
      cid: this.config.clientId,
      ...(parts ? { parts } : {}),
      data,
    };
  }

  private isValidEnvelope<T>(
    envelope: SealedPartEnvelope<T> | undefined,
    expectedPart: CookieType,
    expectedSid?: string,
  ): envelope is SealedPartEnvelope<T> {
    if (!envelope || typeof envelope !== 'object') {
      return false;
    }

    if (
      envelope.v !== 1 ||
      envelope.part !== expectedPart ||
      envelope.iss !== this.config.issuerBaseURL ||
      envelope.cid !== this.config.clientId ||
      typeof envelope.sid !== 'string' ||
      envelope.sid.length === 0
    ) {
      return false;
    }

    if (expectedSid !== undefined && envelope.sid !== expectedSid) {
      return false;
    }

    return true;
  }

  private assertBaseSessionBudget(
    cookies: CookieStore,
    baseWrites: SealedCookieWrites,
  ): void {
    const sessionBytes = cookieHeaderBytes(baseWrites);
    if (sessionBytes > SESSION_COOKIE_HEADER_LIMIT_BYTES) {
      throw new Error(
        `The session's cookies need ${sessionBytes} bytes of a request's Cookie header, more than ${SESSION_COOKIE_HEADER_LIMIT_BYTES}.`,
      );
    }

    const remainingTransactions = this.getRemainingTransactionCookies(cookies);
    if (remainingTransactions.length === 0) {
      return;
    }

    const sessionPairs = baseWrites
      .filter(([, value]) => value !== '')
      .map(([name, value]) => ({ name, value }));
    const combinedBytes = cookiePairsHeaderBytes([
      ...sessionPairs,
      ...remainingTransactions,
    ]);
    if (combinedBytes > AUTH_COOKIE_HEADER_LIMIT_BYTES) {
      throw new Error(
        `The session's cookies combined with pending login cookies need ${combinedBytes} bytes of a request's Cookie header, more than ${AUTH_COOKIE_HEADER_LIMIT_BYTES}.`,
      );
    }
  }

  private assertOverlayCombinedBudget(
    cookies: CookieStore,
    overlayWrites: SealedCookieWrites,
    retained?: { name: string; value: string },
  ): void {
    const allPairs: Array<{ name: string; value: string }> = overlayWrites
      .filter(([, value]) => value !== '')
      .map(([name, value]) => ({ name, value }));

    if (retained) allPairs.push(retained);
    for (const type of BASE_COOKIE_TYPES) {
      const base = this.name(type);
      const whole = cookies.get(base)?.value;
      if (whole) {
        allPairs.push({ name: base, value: whole });
        continue;
      }
      for (let i = 0; i < MAX_PIECES; i++) {
        const chunkName = `${base}.${i}`;
        const chunkValue = cookies.get(chunkName)?.value;
        if (chunkValue) {
          allPairs.push({ name: chunkName, value: chunkValue });
        }
      }
    }

    allPairs.push(...this.getRemainingTransactionCookies(cookies));

    const combinedBytes = cookiePairsHeaderBytes(allPairs);
    if (combinedBytes > AUTH_COOKIE_HEADER_LIMIT_BYTES) {
      throw new Error(
        `The session's cookies combined with pending login cookies need ${combinedBytes} bytes of a request's Cookie header, more than ${AUTH_COOKIE_HEADER_LIMIT_BYTES}.`,
      );
    }
  }

  private getRemainingTransactionCookies(
    cookies: CookieStore,
  ): Array<{ name: string; value: string }> {
    const txName = this.config.transaction.name;
    const names = [
      ...Array.from(
        { length: MAX_CONCURRENT_TRANSACTIONS },
        (_, index) => `${txName}.${index}`,
      ),
      txName,
    ];
    const pairs: Array<{ name: string; value: string }> = [];
    for (const name of names) {
      const value = cookies.get(name)?.value;
      if (value) {
        pairs.push({ name, value });
      }
    }
    return pairs;
  }

  private name(type: CookieType): string {
    return `${this.cookieName}.${type}`;
  }

  private write(cookies: CookieStore, writes: SealedCookieWrites): void {
    for (const [name, value, options] of writes) {
      cookies.set(name, value, options);
    }
  }
}
