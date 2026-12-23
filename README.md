# @go-mondo/auth-js

JavaScript and TypeScript authentication SDK for Mondo Identity.

This package provides an OAuth/OIDC auth layer for standalone Fetch servers,
Next.js apps, and React frontends. It ships a framework-agnostic Fetch handler
(`@go-mondo/auth-js/server`), a Next.js auth client (`@go-mondo/auth-js/next`,
also re-exported from `@go-mondo/auth-js` and `@go-mondo/auth-js/client`) that
mounts auth routes, protects routes from `proxy.ts`, reads the current session,
and returns or refreshes access tokens, plus browser hooks
(`@go-mondo/auth-js/hooks`).

## Install

The SDK requires Node.js 24 or later. CI tests Node.js 24 and 26.

```sh
pnpm add @go-mondo/auth-js
```

### Peer-version guidance

- **Next.js**: `next >= 15` is declared as an optional peer dependency. Use a
  currently supported, security-patched release (for example, `next >= 16.5.3`
  on Next.js 16, or the latest patched 15.x release) and audit transitive
  dependencies in your application lockfile.
- **React & TanStack Query**: Optional peer dependencies (`react >= 18`,
  `@tanstack/react-query >= 5`) required only when importing browser hooks from
  `@go-mondo/auth-js/hooks`.

## Public Entry Points

This package uses explicit subpath exports:

- `@go-mondo/auth-js/server` — standalone Fetch auth route handler (`createAuthHandler`).
- `@go-mondo/auth-js/next` (also `@go-mondo/auth-js` and `@go-mondo/auth-js/client`) — Next.js auth client (`createAuth`).
- `@go-mondo/auth-js/hooks` — browser hooks, token provider, and cross-tab sync helpers.
- `@go-mondo/auth-js/config`, `@go-mondo/auth-js/session`, `@go-mondo/auth-js/oauth`, `@go-mondo/auth-js/errors` — supporting public types and errors.

## Standalone server and React frontend

A static React frontend can use the same OIDC login flow with a small same-origin
Node server. Set the environment values below on that server.
Create the handler once and mount it on the five configured auth routes.

```ts
import { createAuthHandler } from '@go-mondo/auth-js/server';

export const handle = createAuthHandler({
  authorization: { scope: 'openid profile email offline_access' },
});

// In a server route that receives a Fetch Request:
export async function GET(request: Request) {
  return handle(request);
}
export const POST = GET;
```

Pass the public request URL and its Cookie header through your HTTP adapter.
Forward the returned status, body, Location, `Cache-Control`, and each
`Set-Cookie` header. For API Gateway HTTP API payload v2, put
`response.headers.getSetCookie()` in the Lambda response's `cookies` array.
Every sensitive auth response sets `Cache-Control: private, no-store`; verify
that your CDN, reverse proxy, or hosting layer preserves this header and never
caches auth routes. Both the Next.js and standalone adapters share the same
safe default session response (`user`, `issuedAt`, `updatedAt`, `expiresAt`),
return `401` when no session exists, and never include access, refresh, or ID
tokens in `/auth/session`. Calling the session route touches idle expiry by
default. Sealed cookies and OIDC configuration are shared across both adapters.

In the React app, install React and TanStack Query to use the hooks. The server
entry point can be installed on its own. Browser routes default to the same-origin
`/auth/*` paths and can also be passed explicitly.

```ts
import {
  createAccessTokenProvider,
  redirectToLogin,
} from '@go-mondo/auth-js/hooks';

const tokens = createAccessTokenProvider({ route: '/auth/access-token' });
export const login = () => redirectToLogin({ route: '/auth/login' });
export const getWorkspaceToken = (resource: string) =>
  tokens.getAccessToken({ resource });
```

## Environment

At minimum, configure:

```env
# Generate an independent 32+ byte secret per environment (e.g. `openssl rand -hex 32`)
MONDO_SECRET="replace-with-independently-generated-32-byte-secret"
MONDO_ISSUER_BASE_URL="https://identity.example.com"
APP_BASE_URL="http://localhost:3000"
MONDO_CLIENT_ID="your-client-id"
MONDO_CLIENT_SECRET="your-client-secret"
```

Common optional values:

```env
MONDO_AUDIENCE="https://api.example.com"
MONDO_SCOPE="openid profile email offline_access"
# Additional trusted hosts or wildcard preview domains for login/callback/logout:
MONDO_TRUSTED_HOSTS="preview.example.com,*.previews.example.com"

NEXT_PUBLIC_LOGIN_ROUTE="/auth/login"
NEXT_PUBLIC_SESSION_ROUTE="/auth/session"
NEXT_PUBLIC_ACCESS_TOKEN_ROUTE="/auth/access-token"
CALLBACK_ROUTE="/auth/callback"
LOGOUT_ROUTE="/auth/logout"
SESSION_ROUTE="/auth/session"
# Set to "false" in server-only apps to disable browser access-token delivery:
ACCESS_TOKEN_ROUTE="/auth/access-token"
AUTHORIZATION_ERROR_ROUTE="/auth/denied"
LOGIN_ERROR_ROUTE="/auth/login-error"
CALLBACK_ERROR_ROUTE="/auth/callback-error"
POST_LOGOUT_REDIRECT_ROUTE="/"

MONDO_SESSION_IDLE_DURATION="86400"
MONDO_SESSION_ABSOLUTE_DURATION="604800"
MONDO_TRANSACTION_TTL="600"
MONDO_COOKIE_SECURE="true"
MONDO_COOKIE_SAME_SITE="lax"
```

`MONDO_SECRET` is used by `iron-session` to seal session and transaction
cookies. Generate an independent random secret of at least 32 characters for
each environment (for example with `openssl rand -hex 32`). For secret
rotation, pass an array of secrets (`[newSecret, oldSecret]`) or an explicit
numeric-keyed map (`{ '2': newSecret, '1': oldSecret }`) when creating the auth
client. Secret identifiers remain stable when new secrets are added and old
ones are retired, so active cookies continue unsealing across rotation steps.

`MONDO_ISSUER_BASE_URL` and all discovered OIDC endpoints must use `https://`.
Plain `http://` is permitted only for parsed loopback hosts (`localhost`,
`127.0.0.1`, `[::1]`) during local development.

## Quick Start

Create one auth client and reuse it everywhere.

```ts
// src/lib/auth.ts
import { createAuth } from '@go-mondo/auth-js';

export const auth = createAuth();
```

Mount the auth routes.

```ts
// src/app/auth/[...auth]/route.ts
import { auth } from '@/lib/auth';

export const GET = auth.handleAuth();
export const POST = auth.handleAuth();
```

Protect routes with `proxy.ts`.

```ts
// src/proxy.ts
import { auth } from '@/lib/auth';

export function proxy(request: Request) {
  return auth.proxy(request);
}

export const config = {
  matcher: [
    '/((?!_next/static|_next/image|favicon.ico|sitemap.xml|robots.txt).*)',
  ],
};
```

Link users to login with a normal anchor. Logging out is a `POST`, from a form:
a `GET` (a link or image on any site) is refused, so no other site can log a
user out. Attach `onLogoutFormSubmit` (from `@go-mondo/auth-js/hooks`) on
client-rendered logout forms so other open tabs clear cached tokens and profiles
immediately before the browser follows the `303` redirect.

```tsx
'use client';

import { onLogoutFormSubmit } from '@go-mondo/auth-js/hooks';

export function AuthLinks() {
  return (
    <nav>
      <a href="/auth/login">Log in</a>
      <form action="/auth/logout" method="post" onSubmit={onLogoutFormSubmit}>
        <button type="submit">Log out</button>
      </form>
    </nav>
  );
}
```

## Public Routes and Server-Side Authorization

If your matcher covers the whole app, pass public paths to `auth.proxy`.

- `'/'` matches **only** the home page (`/`), never the rest of the site.
- Other string entries match exact path segments and their descendants:
  `'/pricing'` matches `'/pricing'` and `'/pricing/pro'`, and does **not**
  match `'/pricing-admin'` or `'/pricing2'`.
- Regular expressions are tested directly against `pathname`.

```ts
// src/proxy.ts
import { auth } from '@/lib/auth';

export function proxy(request: Request) {
  return auth.proxy(request, {
    publicPaths: ['/', '/pricing', /^\/blog(\/.*)?$/],
  });
}
```

Unauthenticated safe navigations (`GET` and `HEAD`) redirect with
`303 See Other` to the configured login route with a same-origin `returnTo`
query parameter. Unauthenticated unsafe requests (`POST`, `PUT`, `PATCH`,
`DELETE`, etc.) receive `401 Unauthorized` so form or API bodies are never
forwarded to the login route or identity provider.

You can also compose `auth.proxy()` with other proxy checks. Always scope
custom path prefixes by full path segment so sibling routes cannot bypass
protection:

```ts
// src/proxy.ts
import { timingSafeEqual } from 'node:crypto';
import { type NextRequest, NextResponse } from 'next/server';
import { auth } from '@/lib/auth';

const publicPaths = ['/', '/pricing', /^\/blog(\/.*)?$/];

function matchesSegment(pathname: string, prefix: string) {
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

function matchesSharedSecret(
  provided: string | null,
  expected: string | undefined,
) {
  if (!provided || !expected) return false;
  const providedBuf = Buffer.from(provided);
  const expectedBuf = Buffer.from(expected);
  return (
    providedBuf.length === expectedBuf.length &&
    timingSafeEqual(providedBuf, expectedBuf)
  );
}

export async function proxy(request: NextRequest) {
  const { pathname, search } = request.nextUrl;

  if (pathname === '/healthz') {
    return Response.json({ ok: true });
  }

  if (matchesSegment(pathname, '/api/webhooks')) {
    const signature = request.headers.get('x-webhook-signature');

    if (!matchesSharedSecret(signature, process.env.WEBHOOK_SHARED_SECRET)) {
      return new Response(null, { status: 401 });
    }

    return NextResponse.next();
  }

  if (matchesSegment(pathname, '/admin')) {
    const response = await auth.proxy(request, {
      returnTo: `${pathname}${search}`,
    });

    response?.headers.set('x-route-scope', 'admin');
    return response;
  }

  return auth.proxy(request, {
    publicPaths,
    returnTo: `${pathname}${search}`,
  });
}

export const config = {
  matcher: [
    '/((?!_next/static|_next/image|favicon.ico|sitemap.xml|robots.txt).*)',
  ],
};
```

### Enforce authorization at data access points

Treat `proxy.ts` as a request-boundary guard, never as your only authorization
check. Always verify `await auth.getSession()` and check roles, tenant
membership, or resource ownership directly inside Server Components, Route
Handlers, Server Actions, and data-access helpers before reading or mutating
private data.

## Reading the Session

Use the auth client from server components, route handlers, and server actions.

```tsx
// src/app/account/page.tsx
import { auth } from '@/lib/auth';

export default async function AccountPage() {
  const session = await auth.getSession();

  if (!session) {
    return null;
  }

  return <h1>{session.user.email}</h1>;
}
```

The default session JSON endpoint is mounted at `/auth/session`. It returns
only the safe public session shape (`{ user, issuedAt, updatedAt, expiresAt }`)
with `Cache-Control: private, no-store`, or `401 Unauthorized` when no valid
session exists. Access, refresh, and ID tokens are never included in the
default session response.

```ts
const response = await fetch('/auth/session', { credentials: 'same-origin' });
```

## Reading the User in Client Components

Client components can read the current user with the TanStack Query hook from
the focused user hook entry point. Your app must provide a
`QueryClientProvider`.

```sh
pnpm add @tanstack/react-query
```

```tsx
// src/app/providers.tsx
'use client';

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { type ReactNode, useState } from 'react';

export function Providers({ children }: { children: ReactNode }) {
  const [queryClient] = useState(() => new QueryClient());

  return (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  );
}
```

```tsx
'use client';

import { useUserProfile } from '@go-mondo/auth-js/hooks';

type MondoClaims = {
  roles?: string[];
  org_id?: string;
};

export function ProfileButton() {
  const { data: user, isLoading } = useUserProfile<MondoClaims>();

  if (isLoading) {
    return null;
  }

  return <span>{user?.email ?? 'Signed out'}</span>;
}
```

The hook calls `/auth/session` by default and returns `undefined` for 401/403
responses. It can read either the default session JSON shape or a transformed
route that returns `session.user` directly.

## Getting an Access Token

On the server, call `getAccessToken`. If the stored access token is expired and
a refresh token is available, the package refreshes the access token and writes
the updated authorization data back to the sealed session cookies.

```ts
// src/app/api/reports/route.ts
import { auth } from '@/lib/auth';

export async function GET() {
  const { accessToken } = await auth.getAccessToken({
    scopes: ['reports:read'],
  });

  const upstream = await fetch('https://api.example.com/reports', {
    headers: {
      authorization: `Bearer ${accessToken}`,
    },
  });

  return Response.json(await upstream.json(), { status: upstream.status });
}
```

The default access-token JSON endpoint is mounted at `/auth/access-token`.
Prefer server-side access-token usage whenever possible. For server-only apps
that never send bearer tokens to the browser, disable the endpoint via
`routes: { accessToken: false }` (or `ACCESS_TOKEN_ROUTE="false"`) or
`auth.handleAuth({ accessToken: false })`.

When browser token delivery is enabled, restrict what the browser can request
with `allowedResources` and `allowedScopes` (and remember that a custom
`transform` returning `undefined`, `null`, `false`, `""`, or `{}` fails closed
with `403`):

```ts
export const GET = auth.handleAuth({
  accessToken: {
    resource: 'https://api.example.com/workspaces/default',
    allowedResources: ['https://api.example.com/workspaces/default'],
    scopes: ['reports:read'],
    allowedScopes: ['reports:read'],
  },
});
export const POST = GET;
```

`allowedResources` requires every request to resolve to a listed resource
(either via static `resource` or in the `POST` body). `allowedScopes` restricts
the **granted** scopes on tokens delivered to the browser: if a request omits
`scopes` and no static `scopes` are set, `allowedScopes` must also include the
login scopes (for example `openid`, `profile`, `email`) so default requests
succeed; otherwise set static `scopes` (as shown above) or pass `scopes` from
`useAccessToken` so the route downscopes via refresh.

Client components can request a current or refreshed access token with
`useAccessToken`. The server still owns the refresh token; browser code only
receives the short-lived access token returned by the mounted access-token
route.

Because a plain HTML `<form action="/auth/logout" method="post">` navigates
through a `303` redirect without running browser-side notification code on its
own, apps that cache tokens or user profiles in the browser (`useUserProfile`,
`useAccessToken`, or `createAccessTokenProvider`) should wire
`onSubmit={onLogoutFormSubmit}` on their logout form (or call
`notifyAuthStateChange('logout')` when starting a programmatic logout or
landing on a dedicated signed-out page). Terminal `401` responses
(`ERR_MISSING_SESSION`, `ERR_INVALID_REFRESH_TOKEN`) also trigger automatic
invalidation across tabs. A change to the profile subject (`sub`) or a switch
between known tenants (`tnt`) does the same. If a profile omits `tnt`, the
SDK keeps the last known tenant for that subject, including during refresh
recovery. The SDK invalidates its caches before calling application listeners
registered with `subscribeAuthStateChange`.

Auth hooks accept hydrated data and `initialData` until the first logout,
identity change, terminal session failure, or explicit auth cache clear on
the page. After that, even a newly mounted `QueryClient` ignores those
preloads until the page reloads. A server request started under the previous
login can finish later and carry a newer timestamp. Enabled hooks fetch
fresh data when needed. Disabled hooks can use `refetch()`.

Both hooks honor cancellation from TanStack Query and from `request.signal`.
They ignore `placeholderData`, including `keepPreviousData`, so a pending
query cannot display a profile or token from another account.
On an account or tenant switch, the SDK clears cached tokens before notifying
profile observers. It also rejects late server streams from earlier sessions
before they can trigger an account switch. If a listener signs out or
switches accounts during a profile update, `fetchUserProfile()` returns
`undefined` for the superseded request.

When signed out, `useUserProfile` passes `undefined` to `select`, so
`select: (user) => user?.name ?? 'Guest'` still returns `'Guest'`.
`useAccessToken` only calls `select` when it has a token. If a selector
throws, the hook and its `refetch()` result report the error with
`data: undefined` so the previous account's data stays hidden. Both hooks
preserve selector memoization across renders. Session changes trigger a
fresh read even when `notifyOnChangeProps` excludes `data`.

Clearing credentials and replacing profiles across accounts or tenants bypass
custom `structuralSharing` functions, and `resetQueries()` after logout keeps
the previous credentials cleared.
Each tab clears its caches on every terminal failure and deduplicates public
logout notifications locally.

```tsx
'use client';

import { useAccessToken } from '@go-mondo/auth-js/hooks';

export function ReportsClient() {
  const { data: token } = useAccessToken({
    resource: 'https://api.example.com/workspaces/default',
    scopes: ['reports:read'],
  });

  return <button disabled={!token}>Load reports</button>;
}
```

When `scopes`, `refresh`, `refreshBeforeExpiresIn`, or `resource` are provided,
the hook POSTs JSON to `/auth/access-token`. Both the application policy
(`allowedScopes` / `allowedResources`) and the authorization server validate
the request, and required scopes are verified again after every refresh.

For imperative browser API clients, use `createAccessTokenProvider` so repeated
API calls do not hit `/auth/access-token` before every request. Always restrict
bearer-token wrappers to trusted API origins before attaching `Authorization`
headers:

```ts
// src/lib/api.ts
import { createAccessTokenProvider } from '@go-mondo/auth-js/hooks';

const API_ORIGIN = 'https://api.example.com';

const tokens = createAccessTokenProvider({
  scopes: ['reports:read'],
});

export async function apiFetch(input: string | URL, init?: RequestInit) {
  const target = new URL(input, API_ORIGIN);
  if (target.origin !== API_ORIGIN) {
    throw new Error(
      `Refusing to send bearer token to untrusted origin: ${target.origin}`,
    );
  }

  const { accessToken } = await tokens.getAccessToken();
  const headers = new Headers(init?.headers);
  headers.set('authorization', `Bearer ${accessToken}`);

  return fetch(target, {
    ...init,
    headers,
  });
}
```

### Tokens for a resource

To get an access token for a specific resource, pass an
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) `resource`. The package
always uses the stored refresh token to get a new token for that resource and
returns it without storing it. The session keeps the token it signed in with,
and a rotated refresh token is the only change persisted.

Because a rotated refresh token is written to the session cookies, request
resource tokens where cookies can be set, such as a route handler, server
action, or the access-token route. Elsewhere, such as in a Server Component,
`getAccessToken` throws `ERR_FAILED_SESSION_UPDATE` if the refresh token
rotates.

```ts
// src/app/api/workspaces/[tenantId]/route.ts
import { auth } from '@/lib/auth';

export async function GET(
  _req: Request,
  { params }: { params: Promise<{ tenantId: string }> },
) {
  const { tenantId } = await params;
  const { accessToken } = await auth.getAccessToken({
    resource: `https://api.example.com/workspaces/${tenantId}`,
  });

  // ...call the API with `authorization: Bearer ${accessToken}`
}
```

In the browser, `createAccessTokenProvider` and `useAccessToken` cache one token
per resource. `clear({ resource })` clears a single resource's token.

Within one server instance, concurrent grants for the same refresh token run
one at a time. Each grant uses the latest rotated token and receives a revision
number. The SDK reads the highest revision for the current login, so two
responses can arrive in either order. If the identity provider rotates refresh tokens
and the app runs on several instances, avoid requesting tokens for several
resources at the same time.

```ts
import { createAccessTokenProvider } from '@go-mondo/auth-js/hooks';

const tokens = createAccessTokenProvider();

export async function getWorkspaceToken(tenantId: string) {
  const { accessToken } = await tokens.getAccessToken({
    resource: `https://api.example.com/workspaces/${tenantId}`,
  });

  return accessToken;
}
```

The authorization server decides which resources the session may access.
`getAccessToken` throws an `AccessTokenError` with code `ERR_INVALID_TARGET`
when the server refuses a resource. The access-token route then answers `403`
with `error: "ERR_INVALID_TARGET"`. Signing in again won't help, so don't treat
it like a `401`. The route answers `400` with `error: "ERR_INVALID_REQUEST"`
when a `resource` is not an absolute `https:` URL without embedded credentials,
a fragment, control characters, or whitespace (`http:` is allowed only for
`localhost`, `127.0.0.1`, and `[::1]`). A static
`resource` passed to the access-token handler is checked the same way and
throws a `ConfigError` when the handler is created.

When the access-token route returns a non-2xx response, `fetchAccessToken` throws
a typed `FetchAccessTokenError` that app code can distinguish with `instanceof`.
Always distinguish `401` (missing/expired session — redirect to login) from
`403` (permission or resource refusal — do not redirect in a loop), and verify
the API origin before attaching a bearer token:

```ts
// src/lib/api.ts
import {
  FetchAccessTokenError,
  fetchAccessToken,
  redirectToLogin,
} from '@go-mondo/auth-js/hooks';

const API_ORIGIN = 'https://api.example.com';

export async function apiFetch(input: string | URL, init?: RequestInit) {
  const target = new URL(input, API_ORIGIN);
  if (target.origin !== API_ORIGIN) {
    throw new Error(
      `Refusing to send bearer token to untrusted origin: ${target.origin}`,
    );
  }

  let token: string;

  try {
    const result = await fetchAccessToken();
    token = result.accessToken;
  } catch (error) {
    if (error instanceof FetchAccessTokenError) {
      if (error.status === 401) {
        // Session expired or refresh token revoked; start a fresh login.
        await redirectToLogin();
        return new Response(null, { status: 401 });
      }
      if (error.status === 403) {
        // Insufficient scope or forbidden resource; re-login will not help.
        throw error;
      }
    }
    throw error;
  }

  const headers = new Headers(init?.headers);
  headers.set('authorization', `Bearer ${token}`);

  return fetch(target, {
    ...init,
    headers,
  });
}
```

## Custom Configuration

You can configure the client in code instead of relying only on environment
variables.

```ts
// src/lib/auth.ts
import { createAuth } from '@go-mondo/auth-js';

export const auth = createAuth({
  baseURL: 'https://app.example.com',
  issuerBaseURL: 'https://identity.example.com',
  clientId: 'client-id',
  clientSecret: 'client-secret',
  secret: [
    'new-32-character-or-longer-secret',
    'old-32-character-or-longer-secret',
  ],
  authorization: {
    audience: 'https://api.example.com',
    scope: 'openid profile email offline_access reports:read',
  },
  routes: {
    authorizationError: '/auth/denied',
    loginError: '/auth/login-error',
    callbackError: '/auth/callback-error',
  },
  session: {
    idleDuration: 60 * 60 * 24,
    absoluteDuration: 60 * 60 * 24 * 7,
    cookie: {
      secure: true,
      sameSite: 'lax',
    },
  },
});
```

Configuration is validated with Zod at client initialization. The schema is
described in code so validation errors, generated docs, and future examples can
all draw from the same source of truth.

## Typed Claims

Pass your app-specific claims to `createAuth` to type `session.user`.

```ts
import { createAuth } from '@go-mondo/auth-js';

type MondoClaims = {
  roles?: string[];
  org_id?: string;
};

export const auth = createAuth<MondoClaims>();
```

```ts
const session = await auth.getSession();
session?.user.roles;
```

## Mounted Routes

By default, `auth.handleAuth()` handles:

- `/auth/login`: starts the authorization-code login flow.
- `/auth/callback`: verifies the callback and stores the session.
- `/auth/logout`: by `POST` only, clears the local application session and
  revokes its refresh token at the provider. With `logout: { singleLogOut: true }`,
  it also sends the browser through the provider's `end_session_endpoint`
  (OpenID Connect RP-Initiated Logout) with the session's ID token, coming back
  to the post-logout redirect route, which must be registered with the provider
  (a `returnTo` query value is ignored with single logout). A provider that
  can't be reached, or has no `end_session_endpoint`, gets an app-only logout.
- `/auth/session`: returns the current session as JSON.
- `/auth/access-token`: returns or refreshes the current access token.

A relative `login.returnTo` such as `/profile` resolves against the validated
callback origin. This keeps users on the same trusted preview host after login.

Set `routes.authorizationError` or `AUTHORIZATION_ERROR_ROUTE` to redirect
verified provider authorization errors, including denied consent, to an
application-owned page. Set `routes.loginError` or `LOGIN_ERROR_ROUTE` for
login route failures, and `routes.callbackError` or `CALLBACK_ERROR_ROUTE` for
callback handler failures. When unset, the callback route returns a small
built-in HTML response for provider authorization errors and handler failures
throw as SDK errors.

## Session Cookies

The session is split into sealed `iron-session` cookies, each cryptographically
bound to the same login identifier (`sid`), cookie purpose, issuer, and client:

- `__Host-Mondo.Session`: user claims and session timestamps.
- `__Host-Mondo.Authorization`: initial access token, expiry, scopes, and refresh token.
- `__Host-Mondo.Authentication`: raw ID token.
- `__Host-Mondo.Touch.0` and `.1` hold idle-expiry updates.
- `__Host-Mondo.Refresh.0` and `.1` hold successive authorization updates.
  Each sealed update identifies its login. Delayed responses reuse those
  four names, so they cannot grow the cookie header with each sign-in.

If any base cookie part is missing, swapped across logins, or bound to a different
issuer or client, the entire session is rejected (stale `Touch`/`Refresh` overlays
from a prior `sid` are ignored and cleared on the next login or logout). Login
transaction verification is stored in up to 3 bounded physical cookies
(`__Host-Mondo.Verification.0`..`.2`) with an explicit short lifetime (10 minutes
by default, configurable via `transaction.ttl`) and does not clear an existing
session until the replacement callback succeeds.

If delayed responses overwrite a reused slot, the worker that wrote the update
can recover its latest sealed value. Each auth client retains up to 2,000
sealed updates in memory and checks the session's absolute expiry before
using them. Recovery requires the bound base cookies and an occupied slot.
If more updates overlap than fit in the two slots, a worker restart, eviction,
or a switch to another worker can require a fresh sign-in.

When using `authorization.response_mode: 'form_post'`, browsers send a
cross-site `POST` from the identity provider to `/auth/callback`, so set
`transaction.cookie.sameSite: 'none'` (with `secure: true`) for the
verification cookie. The SDK saves the replacement slot numbers and a short
identifier for the previous login in that sealed cookie. If the browser omits
the previous session cookies on callback, the SDK rechecks that login's slot
placement when the cookies are visible again. This accounts for rotations
that completed while the browser was at the identity provider.
Verify cookie delivery for both `query` and `form_post`
modes in your target browsers before shipping.

A browser keeps cookies of at most 4,096 bytes. A base session part whose seal
doesn't fit, usually `Authorization` when the access token lists many granted
scopes, is split across numbered cookies (`__Host-Mondo.Authorization.0`, `.1`,
and so on) and joined again when it's read. When it shrinks back to one cookie,
or the session ends, the pieces are cleared.

The SDK budgets 14 KiB for authentication cookies, leaving 2 KiB under Node's
default 16 KiB request header limit. This includes both slots for each type
of session update.

- **Base session (`Session` + `Authorization` + `Authentication`)**: up to
  **12 KiB (12,288 bytes)** of the `Cookie` header (matching v2.x). Larger
  sessions are refused without modifying existing cookies.
- **Refreshed authorization (`Refresh`)** uses up to **3,800 bytes per slot**
  (capped by the remaining 14 KiB combined headroom, less room held back for a
  missing `Touch` overlay, the opposite alternating `Refresh` slot, and a
  minimal login transaction), including sealing
  overhead—enough to cache typical JWT access tokens (up to ~2.4 KB) in full.
  If the full grant does not fit, the caller still receives the access token
  and the SDK persists the rotated refresh token. The next call to
  `getAccessToken()` obtains a fresh grant when the access token was too large
  to cache. An unchanged sign-in token remains available after a resource grant.
  Login checks that the refresh token itself fits before replacing an existing
  session. If a later rotation exceeds this limit even on its own, the session
  update fails and the user may need to sign in again.
- **Sliding expiry (`Touch`)** uses up to **448 bytes per slot**.
- **Pending login transactions (`Verification.0`..`.2`)**: up to **4 KiB
  (4,096 bytes)** combined (**1,364 bytes** per slot, including sealing overhead
  and PKCE/nonce/state claims—roughly ~450 characters of `returnTo` URL per slot
  with default names). When a longer `returnTo` URL exceeds the slot budget, the
  SDK gracefully falls back to the pathname without query/fragment (or `/` if
  the path alone is too long) instead of failing login. While a session is
  signed in, pending logins also leave room for the session's `Touch` overlay
  and a rotation-only `Refresh` overlay (refresh tokens up to about 512
  characters) that it hasn't written yet. If that leaves no room for the new
  login, the login is still saved without the reserve.
- **Failed sliding-expiry writes** don't fail the request: `touch()` returns the
  current session unchanged and logs a warning.
- **Stateless concurrent logins**: Sequential concurrent logins up to 3 occupy
  distinct physical slots cleanly. Simultaneous empty-jar starts hash `state`
  across the 3 slots without shared server state, so two simultaneous empty-jar
  tabs have a 1-in-3 chance of colliding on the same slot (in which case the
  overwritten tab receives a state mismatch and can retry).

nginx keeps each request header line within 8 KiB by default, so behind nginx
raise `large_client_header_buffers` (and `proxy_buffer_size` for the
`Set-Cookie` headers on the way back) if sessions are split.

Cookies are HTTP-only by default. The default names use the `__Host-` prefix,
which requires secure, host-only cookies with `Path=/`. If you need domain-wide
cookies for subdomains, configure non-`__Host-` names such as `__Secure-Mondo`
and set the cookie domain explicitly.

For local development, `http://localhost` is normally handled specially by
browsers for secure cookies. Custom local hostnames served over plain HTTP may
need HTTPS or explicit non-prefixed development cookie names.

## Session Expiration, Role Changes, and Revocation

Sessions enforce a **bounded lifetime policy**:

- `idleDuration` (default: `86400` seconds / 24 hours) extends the session when
  authenticated activity touches it (`auth.proxy()` or `/auth/session`). Set to
  `false` to disable sliding expiration.
- `absoluteDuration` (default: `604800` seconds / 7 days, max 365 days) caps
  the hard maximum session lifetime from original login regardless of activity.

The stored `expiresAt` timestamp is the earlier of the idle and absolute
expiration times.

### How role changes, account disablement, and revocation take effect

Because `@go-mondo/auth-js` uses stateless sealed cookies:

- **ID token claims (`session.user`)** are captured at login and remain valid
  in the cookie until the user signs in again, logs out, or the session hits
  `idleDuration` or `absoluteDuration`.
- **Access tokens and refresh grants** reflect provider-side account
  disablement, role/scope removal, or refresh-token revocation the next time
  `getAccessToken()` refreshes with the identity provider (and on every API
  call once the short-lived access token expires).
- **Immediate revocation or role enforcement**: For sensitive operations or
  applications requiring immediate disablement/role updates, keep `idleDuration`
  and `absoluteDuration` short, keep access tokens short-lived, and verify
  current user status and permissions against your authoritative database or
  API at server-side data access points.

## Upgrading from 2.x (Security Hardening Migration Notes)

If you are upgrading from `@go-mondo/nextjs-auth@2.0.x`, review these changed defaults and behaviors:

1. **Package rename (`@go-mondo/nextjs-auth` → `@go-mondo/auth-js`)**: Replace
   `@go-mondo/nextjs-auth` with `@go-mondo/auth-js` in `package.json` and import
   paths. All existing subpaths (`.`, `./client`, `./server`, `./hooks`,
   `./config`, `./session`, `./oauth`, `./errors`) continue to work, and
   `./next` is now available as an explicit alias for the Next.js adapter.
2. **Safe `/auth/session` default**: `/auth/session` now returns only
   `{ user, issuedAt, updatedAt, expiresAt }` across both Next.js and
   standalone adapters (no `authorization` or `authentication` tokens). Server
   code that needs tokens should call `auth.getSession()` or
   `auth.getAccessToken()` on the server.
3. **Exact/segment `publicPaths` matching**: `'/'` now matches only the home
   page, and string paths like `'/pricing'` match only `'/pricing'` and
   `'/pricing/...'` (not `'/pricing-admin'`).
4. **Login redirects and unsafe methods**: `auth.proxy()` now responds with
   `303 See Other` for unauthenticated `GET`/`HEAD` requests and
   `401 Unauthorized` for unauthenticated unsafe methods (`POST`, `PUT`,
   `PATCH`, `DELETE`). `/auth/login` accepts `GET` only and redirects with
   `303`.
5. **Bounded session lifetimes**: `session.absoluteDuration` now defaults to
   7 days (`604800`s) and can no longer be disabled with `false`.
6. **Bound session cookies**: Existing 2.0.x unbound session cookies are
   rejected after upgrade; users will seamlessly sign in again to obtain bound
   cookies. Check the [cookie budgets](#session-cookies) with representative
   provider tokens before upgrading; base sessions keep the 12 KiB limit from
   2.x while combined auth cookies stay within 14 KiB.
7. **Trusted hosts for previews and multi-host deployments**: Requests to
   `/auth/login`, `/auth/callback`, and `/auth/logout` must match `baseURL` or
   configured `trustedHosts` (`MONDO_TRUSTED_HOSTS`). Add any preview domains
   explicitly, such as `*.previews.example.com`.
8. **Isolated provider extension fields**: Non-standard token endpoint fields
   are now placed under `session.extensions` instead of being assigned onto the
   top-level `Session` instance.
9. **Strict `/auth/access-token` policy and JSON validation**: `POST` requests
   require same-origin headers and `Content-Type: application/json`, static
   `resource`/`scopes` can no longer be escalated by the browser without
   `allowedResources`/`allowedScopes`, and empty `transform` results fail
   closed with `403`.
10. **Multi-worker refresh rotation note**: In-process refresh-grant queueing
    coordinates concurrent refreshes within a single worker instance. In
    multi-worker deployments with strict single-use rotating refresh tokens,
    avoid firing parallel uncoordinated browser refreshes for multiple resources
    at the exact same instant, or handle `401` (`ERR_INVALID_REFRESH_TOKEN`) by
    re-authenticating.

## Development

```sh
pnpm install
pnpm run check
```

`pnpm run check` runs library type-checking, example type-checking, linting,
formatting checks, tests, and the package build.

## Examples

This repository includes two runnable Next.js examples. Both require your own
Mondo Identity OIDC application credentials.

```sh
pnpm install
pnpm run build
```

Server-rendered profile:

```sh
cd examples/server-profile
cp .env.example .env.local
pnpm dev
```

Client-rendered profile:

```sh
cd examples/client-profile
cp .env.example .env.local
pnpm dev
```

The server example runs on port `3001`; the client example runs on port `3002`.
Register the matching `/auth/callback` URL with your identity provider before
logging in.
