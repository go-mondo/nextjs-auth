import type { SerializeOptions } from 'cookie';
import { getIronSession, type IronSession } from 'iron-session';
import type { Config } from '../../config/types';
import { getSecrets, type Secrets } from '../../crypto/secrets';
import type {
  CookieProvider,
  CookieStore,
  CookieWrite,
} from '../../http/cookies';
import { Session } from '../model';
import type {
  Claims,
  SessionAuthentication,
  SessionAuthorization,
  SessionInterface,
  SessionPart,
} from '../types';
import { AbstractSessionStore } from './abstract-store';
import type { SessionStoreInterface } from './types';

type CookieType = 'Session' | 'Authorization' | 'Authentication';

type IronSessionPayload<Payload> = {
  data: Payload;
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
 * Stateless session store backed by three sealed `iron-session` cookies.
 */
export class NewStatelessSessionStore<
  UserClaims extends Claims,
> extends AbstractSessionStore<UserClaims> {
  private readonly secrets: Secrets;
  private readonly cookieName: string;
  private readonly cookieOptions: SerializeOptions;

  constructor(
    config: Config,
    private readonly cookieStore: CookieProvider,
  ) {
    super(config);

    this.cookieName = config.session.name;
    this.cookieOptions = {
      ...config.session.cookie,
      httpOnly: true,
    };

    this.secrets = getSecrets(config);
  }

  async _get(): Promise<Session<UserClaims> | undefined> {
    const [session, authorization, authentication] = await this.getAllCookies();

    if (!session.data) {
      return undefined;
    }

    return new Session({
      ...session.data,
      authorization: authorization.data || undefined,
      authentication: authentication.data || undefined,
    });
  }

  async _set(payload: Session<UserClaims>): Promise<void> {
    // Seal and size-check all three parts before publishing any session cookie.
    const destination = await this.cookieStore();
    const pending: CookieWrite[] = [];
    const [session, authorization, authentication] = await this.getAllCookies({
      get: (name) => destination.get(name),
      set: (...args) => {
        pending.push(args);
      },
    });

    const {
      user,
      issuedAt,
      updatedAt,
      expiresAt,
      authorization: authz,
      authentication: authn,
    } = payload;

    session.data = { user, issuedAt, updatedAt, expiresAt };
    authentication.data = authn;
    authorization.data = authz;

    await Promise.all([
      session.save(),
      authorization.save(),
      authentication.save(),
    ]);
    for (const cookie of pending) destination.set(...cookie);
  }

  async _delete(): Promise<void> {
    const [session, authorization, authentication] = await this.getAllCookies();

    await Promise.all([
      session.destroy(),
      authorization.destroy(),
      authentication.destroy(),
    ]);
  }

  private async getAllCookies(store?: CookieStore) {
    const cookies = store ?? (await this.cookieStore());
    return await Promise.all([
      this.getCookie<SessionInterface<UserClaims>>('Session', cookies),
      this.getCookie<SessionAuthorization>('Authorization', cookies),
      this.getCookie<SessionAuthentication>('Authentication', cookies),
    ]);
  }

  private async getCookie<S extends SessionPart>(
    type: CookieType,
    cookies: CookieStore,
  ): Promise<IronSession<Partial<IronSessionPayload<S | undefined | null>>>> {
    const ironSession = await getIronSession<
      IronSessionPayload<S | undefined | null>
    >(cookies, {
      cookieName: `${this.cookieName}.${type}`,
      password: this.secrets,
      cookieOptions: this.cookieOptions,
    });

    return ironSession;
  }
}
