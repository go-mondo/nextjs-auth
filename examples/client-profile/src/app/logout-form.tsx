'use client';

import { onLogoutFormSubmit } from '@go-mondo/nextjs-auth/hooks';

export function LogoutForm() {
  return (
    <form action="/auth/logout" method="post" onSubmit={onLogoutFormSubmit}>
      <button type="submit">Log out</button>
    </form>
  );
}
