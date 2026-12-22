import type { Config } from '../config/types';
import {
  redirect,
  resolveTrustedRequestOrigin,
  toSafeRedirect,
} from '../http/url';

export function redirectToErrorRoute(
  config: Config,
  route: string,
  error: string,
  requestUrl: string | URL,
): Response {
  const origin =
    resolveTrustedRequestOrigin(config, requestUrl) ?? config.baseURL;
  const safeBaseUrl = new URL(origin);
  const safeTarget = toSafeRedirect(route, safeBaseUrl) ?? safeBaseUrl.href;
  const redirectUrl = new URL(safeTarget);
  redirectUrl.searchParams.set('error', error);

  return redirect(redirectUrl, 303);
}
