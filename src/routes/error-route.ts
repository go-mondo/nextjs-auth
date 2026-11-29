import { redirect } from '../http/url';
import type { Config } from '../config/types';

export function redirectToErrorRoute(
  config: Config,
  route: string,
  error: string,
  status: 303 | 307 = 307,
): Response {
  const redirectUrl = new URL(route, config.baseURL);
  redirectUrl.searchParams.set('error', error);

  return redirect(redirectUrl, status);
}
