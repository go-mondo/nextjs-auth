import { randomUUID } from 'node:crypto';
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

type StoredTouchOverlay = {
  updatedAt: number;
  expiresAt: number;
};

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
    const touchName = this.name('Touch');
    const refreshName = this.name('Refresh');

    const hasAuthz = this.sealed.has(cookies, authzName);
    const hasAuthn = this.sealed.has(cookies, authnName);
    const hasTouch = this.sealed.has(cookies, touchName);
    const hasRefresh = this.sealed.has(cookies, refreshName);

    const [
      sessionEnv,
      authorizationEnv,
      authenticationEnv,
      touchEnv,
      refreshEnv,
    ] = await Promise.all([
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
      hasTouch
        ? this.sealed.read<SealedPartEnvelope<StoredTouchOverlay>>(
            cookies,
            touchName,
          )
        : Promise.resolve(undefined),
      hasRefresh
        ? this.sealed.read<SealedPartEnvelope<SessionAuthorization>>(
            cookies,
            refreshName,
          )
        : Promise.resolve(undefined),
    ]);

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

    // Apply sid-matching Touch overlay (stale overlays from a prior login are ignored).
    let updatedAt = sessionEnv.data.updatedAt;
    let expiresAt = sessionEnv.data.expiresAt;
    if (
      this.isValidEnvelope(touchEnv, 'Touch', sid) &&
      typeof touchEnv.data?.updatedAt === 'number' &&
      Number.isFinite(touchEnv.data.updatedAt) &&
      typeof touchEnv.data?.expiresAt === 'number' &&
      Number.isFinite(touchEnv.data.expiresAt) &&
      touchEnv.data.updatedAt >= updatedAt
    ) {
      updatedAt = touchEnv.data.updatedAt;
      expiresAt = touchEnv.data.expiresAt;
    }

    // Apply sid-matching Refresh overlay (stale overlays from a prior login are ignored).
    if (
      parts.authorization &&
      this.isValidEnvelope(refreshEnv, 'Refresh', sid) &&
      refreshEnv.data
    ) {
      authorization = refreshEnv.data;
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

    const overlayClears: SealedCookieWrites = OVERLAY_COOKIE_TYPES.flatMap(
      (type) => this.sealed.clear(cookies, this.name(type)),
    );

    const baseWrites = [...sessionWrites, ...authzWrites, ...authnWrites];
    this.assertBaseSessionBudget(cookies, baseWrites);
    this.write(cookies, [...baseWrites, ...overlayClears]);
  }

  /**
   * Writes only the `sid`-bound `Touch` overlay cookie when touching idle
   * expiry so neither a concurrent token refresh nor a concurrent replacement
   * login is ever overwritten.
   */
  protected override async _touch(payload: Session<UserClaims>): Promise<void> {
    if (!payload.sid) {
      return this._set(payload);
    }

    const cookies = await this.cookieStore();
    const touchData: StoredTouchOverlay = {
      updatedAt: payload.updatedAt,
      expiresAt: payload.expiresAt,
    };

    const writes = await this.sealed.plan(
      cookies,
      this.name('Touch'),
      this.wrap('Touch', payload.sid, touchData),
    );
    const touchBytes = cookieHeaderBytes(writes);
    if (touchBytes > TOUCH_COOKIE_HEADER_LIMIT_BYTES) {
      throw new Error(
        `The session's touch cookie needs ${touchBytes} bytes of a request's Cookie header, more than ${TOUCH_COOKIE_HEADER_LIMIT_BYTES}.`,
      );
    }
    this.assertOverlayCombinedBudget(cookies, 'Touch', writes);
    this.write(cookies, writes);
  }

  /**
   * Writes only the `sid`-bound `Refresh` overlay cookie during a token
   * refresh so neither a concurrent session touch nor a concurrent replacement
   * login is ever overwritten.
   */
  async updateAuthorization(payload: Session<UserClaims>): Promise<void> {
    const cookies = await this.cookieStore();
    if (
      !payload.sid ||
      !payload.authorization ||
      !this.sealed.has(cookies, this.name('Authorization'))
    ) {
      return this.set(payload);
    }

    const writes = await this.sealed.plan(
      cookies,
      this.name('Refresh'),
      this.wrap('Refresh', payload.sid, payload.authorization),
    );
    const refreshBytes = cookieHeaderBytes(writes);
    if (refreshBytes > REFRESH_COOKIE_HEADER_LIMIT_BYTES) {
      throw new Error(
        `The session's refreshed authorization cookie needs ${refreshBytes} bytes of a request's Cookie header, more than ${REFRESH_COOKIE_HEADER_LIMIT_BYTES}.`,
      );
    }
    this.assertOverlayCombinedBudget(cookies, 'Refresh', writes);
    this.write(cookies, writes);
  }

  async _delete(): Promise<void> {
    const cookies = await this.cookieStore();

    this.write(
      cookies,
      [...BASE_COOKIE_TYPES, ...OVERLAY_COOKIE_TYPES].flatMap((type) =>
        this.sealed.clear(cookies, this.name(type)),
      ),
    );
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
    replacing: OverlayCookieType,
    overlayWrites: SealedCookieWrites,
  ): void {
    const allPairs: Array<{ name: string; value: string }> = overlayWrites
      .filter(([, value]) => value !== '')
      .map(([name, value]) => ({ name, value }));

    for (const type of [...BASE_COOKIE_TYPES, ...OVERLAY_COOKIE_TYPES]) {
      if (type === replacing) continue;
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
