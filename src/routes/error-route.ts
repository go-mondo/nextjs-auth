import type { Config } from '../config/types';
import { redirect, resolveTrustedRequestOrigin } from '../http/url';

export function redirectToErrorRoute(
  config: Config,
  route: string,
  error: string,
  requestUrl: string | URL,
): Response {
  const origin =
    resolveTrustedRequestOrigin(config, requestUrl) ?? config.baseURL;
  const redirectUrl = new URL(route, origin);
  redirectUrl.searchParams.set('error', error);

  return redirect(redirectUrl, 303);
}
