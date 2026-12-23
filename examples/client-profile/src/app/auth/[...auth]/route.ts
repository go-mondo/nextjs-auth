import { auth } from '@/lib/auth';

const handler = auth.handleAuth({ accessToken: false });

export const GET = handler;
export const POST = handler;
