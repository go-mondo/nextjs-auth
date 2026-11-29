import type { Config } from '../config/types';
import type { CookieProvider } from '../http/cookies';

/** Configuration and cookie access for an auth operation. */
export type MondoInstance = {
  config: Config;
  cookies: CookieProvider;
};
