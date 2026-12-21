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
  SESSION_COOKIE_HEADER_LIMIT_BYTES,
  SealedCookies,
  type SealedCookieWrites,
} from './sealed-cookies';
import type { SessionStoreInterface } from './types';

type CookieType = 'Session' | 'Authorization' | 'Authentication';

const COOKIE_TYPES: readonly CookieType[] = [
  'Session',
  'Authorization',
  'Authentication',
];

type ExpectedParts = {
  authorization: boolean;
  authentication: boolean;
};

type StoredSessionPart<UserClaims extends Claims> =
  SessionInterface<UserClaims> & {
    extensions?: Record<string, unknown>;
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
 * Stateless session store backed by three sealed cookies, each bound to the
 * same login identifier, cookie purpose, issuer, and client, and split across
 * numbered cookies when over the browser's per-cookie limit.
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

    return new Session({
      ...sessionEnv.data,
      authorization,
      authentication,
      sid,
    });
  }

  async _set(payload: Session<UserClaims>): Promise<void> {
    // Seal and plan all three parts before publishing any session cookie.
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

    const writes = [...sessionWrites, ...authzWrites, ...authnWrites];
    this.assertCookieHeaderBudget(cookies, writes);
    this.write(cookies, writes);
  }

  /**
   * Rewrites only the `Session` cookie when touching idle expiry so a
   * concurrent token refresh on `Authorization` is never overwritten.
   */
  protected override async _touch(payload: Session<UserClaims>): Promise<void> {
    if (!payload.sid) {
      return this._set(payload);
    }

    const cookies = await this.cookieStore();
    const { user, issuedAt, updatedAt, expiresAt, extensions } = payload;
    const partsMeta: ExpectedParts = {
      authorization: Boolean(payload.authorization),
      authentication: Boolean(payload.authentication),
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

    const writes = await this.sealed.plan(
      cookies,
      this.name('Session'),
      this.wrap('Session', payload.sid, sessionData, partsMeta),
    );
    this.assertCookieHeaderBudget(
      cookies,
      this.sessionEntriesWithExisting(cookies, 'Session', writes),
    );
    this.write(cookies, writes);
  }

  /**
   * Rewrites only the `Authorization` cookie during a token refresh so a
   * concurrent session touch on `Session` is never overwritten.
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
      this.name('Authorization'),
      this.wrap('Authorization', payload.sid, payload.authorization),
    );
    this.assertCookieHeaderBudget(
      cookies,
      this.sessionEntriesWithExisting(cookies, 'Authorization', writes),
    );
    this.write(cookies, writes);
  }

  async _delete(): Promise<void> {
    const cookies = await this.cookieStore();

    this.write(
      cookies,
      COOKIE_TYPES.flatMap((type) =>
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

  private assertCookieHeaderBudget(
    cookies: CookieStore,
    sessionWrites: SealedCookieWrites,
  ): void {
    const sessionBytes = cookieHeaderBytes(sessionWrites);
    if (sessionBytes > SESSION_COOKIE_HEADER_LIMIT_BYTES) {
      throw new Error(
        `The session's cookies need ${sessionBytes} bytes of a request's Cookie header, more than ${SESSION_COOKIE_HEADER_LIMIT_BYTES}.`,
      );
    }

    const remainingTransactions = this.getRemainingTransactionCookies(cookies);
    if (remainingTransactions.length === 0) {
      return;
    }

    const sessionPairs = sessionWrites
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

  private sessionEntriesWithExisting(
    cookies: CookieStore,
    replacing: CookieType,
    newWrites: SealedCookieWrites,
  ): SealedCookieWrites {
    const entries: SealedCookieWrites = [...newWrites];
    for (const type of COOKIE_TYPES) {
      if (type === replacing) continue;
      const base = this.name(type);
      const whole = cookies.get(base)?.value;
      if (whole) {
        entries.push([base, whole, {}]);
        continue;
      }
      for (let i = 0; i < MAX_PIECES; i++) {
        const chunkName = `${base}.${i}`;
        const chunkValue = cookies.get(chunkName)?.value;
        if (chunkValue) {
          entries.push([chunkName, chunkValue, {}]);
        }
      }
    }
    return entries;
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
