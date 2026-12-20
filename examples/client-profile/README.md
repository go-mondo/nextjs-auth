# Client Profile Example

This example fetches and displays the authenticated session from a client
component.

## Setup

```sh
cp .env.example .env.local
# Generate an independent 32+ byte secret for this environment:
openssl rand -hex 32
pnpm --filter @go-mondo/nextjs-auth-example-client-profile dev
```

Fill in `.env.local` with your generated `MONDO_SECRET` and your Mondo Identity
OIDC application credentials. Keep `MONDO_COOKIE_SECURE="true"` — browsers
treat `http://localhost` as a secure context for `__Host-` cookies.

The application callback URL should be:

```txt
http://localhost:3002/auth/callback
```

The logout redirect URL should be:

```txt
http://localhost:3002/
```

Visit `http://localhost:3002`, log in, and open `/profile`.
