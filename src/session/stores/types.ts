import type { Session } from '../model';
import type { Claims } from '../types';

export interface SessionStoreInterface<UserClaims extends Claims> {
  get(options?: SessionReadOptions): Promise<Session<UserClaims> | undefined>;
  set(session: Session<UserClaims>): Promise<void>;
  delete(): Promise<void>;
  touch(): Promise<Session<UserClaims> | undefined>;
  updateAuthorization?(session: Session<UserClaims>): Promise<void>;
}

export interface SessionReadOptions {
  /**
   * Also return a session past its idle or absolute expiry, as logout does: its tokens may still be valid at the
   * provider.
   */
  includeExpired?: boolean;
}
