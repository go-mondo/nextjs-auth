import { ProfileClient } from './profile-client';

export default function ProfilePage() {
  return (
    <main style={{ margin: '48px auto', maxWidth: 860, padding: 24 }}>
      <nav style={{ display: 'flex', gap: 12, marginBottom: 32 }}>
        <a href="/">Home</a>
        <form action="/auth/logout" method="post">
          <button type="submit">Log out</button>
        </form>
      </nav>
      <ProfileClient />
    </main>
  );
}
