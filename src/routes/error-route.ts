import type { Config } from '../config/types';
import { redirect } from '../http/url';

export function redirectToErrorRoute(
  config: Config,
  route: string,
  error: string,
  status: 303 | 307 = 303,
): Response {
  const redirectUrl = new URL(route, config.baseURL);
  redirectUrl.searchParams.set('error', error);

  return redirect(redirectUrl, status);
}
