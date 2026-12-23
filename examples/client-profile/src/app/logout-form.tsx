'use client';

import { onLogoutFormSubmit } from '@go-mondo/auth-js/hooks';

export function LogoutForm() {
  return (
    <form action="/auth/logout" method="post" onSubmit={onLogoutFormSubmit}>
      <button type="submit">Log out</button>
    </form>
  );
}
