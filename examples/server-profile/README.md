# Server Profile Example

This example shows the authenticated user from a server component and disables
the browser `/auth/access-token` route since tokens are only used server-side.

## Setup

```sh
cp .env.example .env.local
# Generate an independent 32+ byte secret for this environment:
openssl rand -hex 32
pnpm --filter @go-mondo/nextjs-auth-example-server-profile dev
```

Fill in `.env.local` with your generated `MONDO_SECRET` and your Mondo Identity
OIDC application credentials. Keep `MONDO_COOKIE_SECURE="true"` — browsers
treat `http://localhost` as a secure context for `__Host-` cookies.

The application callback URL should be:

```txt
http://localhost:3001/auth/callback
```

The logout redirect URL should be:

```txt
http://localhost:3001/
```

Visit `http://localhost:3001`, log in, and open `/profile`.
