import { auth } from '@/lib/auth';

// Server-only app: disable the browser access-token endpoint.
export const GET = auth.handleAuth({ accessToken: false });
export const POST = auth.handleAuth({ accessToken: false });
