import type { Config } from '../../config/types';
import { assertBoolean } from '../assert';
import type { Session } from '../model';
import type { Claims } from '../types';
import { epoch } from '../utils';
import type { SessionReadOptions, SessionStoreInterface } from './types';

/**
 * Base session store behavior shared by concrete storage implementations.
 *
 * The base class enforces absolute and idle expiry before returning a session.
 */
export abstract class AbstractSessionStore<UserClaims extends Claims = Claims>
  implements SessionStoreInterface<UserClaims>
{
  constructor(protected readonly config: Config) {}

  protected abstract _get(): Promise<Session<UserClaims> | undefined>;
  protected abstract _set(session: Session<UserClaims>): Promise<void>;
  protected abstract _delete(): Promise<void>;

  /**
   * Persists only the updated session timestamps during a touch. Concrete
   * stores can override this to avoid rewriting authorization cookies during
   * concurrent token refreshes.
   */
  protected async _touch(session: Session<UserClaims>): Promise<void> {
    await this._set(session);
  }

  /**
   * Reads and validates the current session.
   *
   * @returns The session, or `undefined` when missing, malformed, or expired (unless `includeExpired`).
   */
  public async get(
    options?: SessionReadOptions,
  ): Promise<Session<UserClaims> | undefined> {
    const { absoluteDuration, idleDuration } = this.config.session;
    const now = epoch();

    try {
      const session = await this._get();

      if (session) {
        assertBoolean(
          Number.isFinite(session.issuedAt) &&
            Number.isFinite(session.updatedAt) &&
            Number.isFinite(session.expiresAt),
          'session timestamps must be finite numbers',
        );

        if (!options?.includeExpired) {
          assertBoolean(
            session.expiresAt > now,
            'it is expired based on the effective session expiry',
          );

          if (idleDuration !== false) {
            assertBoolean(
              session.updatedAt + idleDuration > now,
              'it is expired based on current idleDuration rules',
            );
          }

          assertBoolean(
            session.issuedAt + absoluteDuration > now,
            'it is expired based on current absoluteDuration rules',
          );
        }
      }

      return session;
    } catch {
      return undefined;
    }
  }

  /**
   * Persists a complete session.
   */
  async set(session: Session<UserClaims>): Promise<void> {
    session.expiresAt = calculateExp(session.updatedAt, this.config, {
      issuedAt: session.issuedAt,
    });
    await this._set(session);
  }

  /**
   * Clears the session from the backing store.
   */
  async delete(): Promise<void> {
    await this._delete();
  }

  /**
   * Updates idle expiry timestamps and persists the session.
   *
   * When idle sessions are disabled, this returns the current session
   * without modifying cookies.
   *
   * Sliding expiry is best effort: if the write fails (for example because
   * the cookies no longer fit the request header budget), the session is
   * still returned with its previous timestamps instead of failing the
   * request, so protected pages and the session route keep working.
   */
  async touch(): Promise<Session<UserClaims> | undefined> {
    const session = await this.get();
    if (!session) {
      return;
    }

    if (this.config.session.idleDuration === false) {
      return session;
    }

    const previous = {
      updatedAt: session.updatedAt,
      expiresAt: session.expiresAt,
    };
    const updatedAt = epoch();
    const expiresAt = calculateExp(updatedAt, this.config, {
      issuedAt: session.issuedAt,
    });

    session.updatedAt = updatedAt;
    session.expiresAt = expiresAt;

    try {
      await this._touch(session);
    } catch (error) {
      session.updatedAt = previous.updatedAt;
      session.expiresAt = previous.expiresAt;
      if (
        typeof console !== 'undefined' &&
        typeof console.warn === 'function'
      ) {
        console.warn(
          '[@go-mondo/auth-js] Could not extend the session idle expiry; continuing with the current session.',
          error,
        );
      }
    }

    return session;
  }
}

function calculateExp(
  updatedAt: number,
  config: Config,
  session: Pick<Session, 'issuedAt'>,
): number {
  const { absoluteDuration, idleDuration } = config.session;
  const candidates: number[] = [session.issuedAt + absoluteDuration];

  if (idleDuration !== false) {
    candidates.push(updatedAt + idleDuration);
  }

  return Math.min(...candidates);
}
