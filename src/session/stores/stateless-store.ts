import type { Config } from '../../config/types';
import { getSecrets } from '../../crypto/secrets';
import type { CookieProvider, CookieStore } from '../../http/cookies';
import { Session } from '../model';
import type {
  Claims,
  SessionAuthentication,
  SessionAuthorization,
  SessionInterface,
} from '../types';
import { AbstractSessionStore } from './abstract-store';
import {
  cookieHeaderBytes,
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
 * Stateless session store backed by three sealed cookies, each split across several when it's over the browser's
 * cookie limit.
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
    this.sealed = new SealedCookies(getSecrets(config), config.session.cookie);
  }

  async _get(): Promise<Session<UserClaims> | undefined> {
    const cookies = await this.cookieStore();
    const [session, authorization, authentication] = await Promise.all([
      this.sealed.read<SessionInterface<UserClaims>>(
        cookies,
        this.name('Session'),
      ),
      this.sealed.read<SessionAuthorization>(
        cookies,
        this.name('Authorization'),
      ),
      this.sealed.read<SessionAuthentication>(
        cookies,
        this.name('Authentication'),
      ),
    ]);

    if (!session) {
      return undefined;
    }

    return new Session({
      ...session,
      authorization: authorization || undefined,
      authentication: authentication || undefined,
    });
  }

  async _set(payload: Session<UserClaims>): Promise<void> {
    // Seal and plan all three parts before publishing any session cookie.
    const cookies = await this.cookieStore();
    const {
      user,
      issuedAt,
      updatedAt,
      expiresAt,
      authorization,
      authentication,
    } = payload;
    const parts: Record<CookieType, unknown> = {
      Session: { user, issuedAt, updatedAt, expiresAt },
      Authorization: authorization,
      Authentication: authentication,
    };

    const writes = (
      await Promise.all(
        COOKIE_TYPES.map((type) =>
          this.sealed.plan(cookies, this.name(type), parts[type]),
        ),
      )
    ).flat();
    const bytes = cookieHeaderBytes(writes);
    if (bytes > SESSION_COOKIE_HEADER_LIMIT_BYTES) {
      throw new Error(
        `The session's cookies need ${bytes} bytes of a request's Cookie header, more than ${SESSION_COOKIE_HEADER_LIMIT_BYTES}.`,
      );
    }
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

  private name(type: CookieType): string {
    return `${this.cookieName}.${type}`;
  }

  private write(cookies: CookieStore, writes: SealedCookieWrites): void {
    for (const [name, value, options] of writes) {
      cookies.set(name, value, options);
    }
  }
}
