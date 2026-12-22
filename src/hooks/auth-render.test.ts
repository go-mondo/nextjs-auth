// @vitest-environment jsdom
import {
  QueryClient,
  QueryClientProvider,
  QueryObserver,
  type UseQueryResult,
} from '@tanstack/react-query';
import { act, createElement, type ReactNode, useEffect } from 'react';
import { createRoot } from 'react-dom/client';
import { renderToString } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useAccessToken } from './access-token';
import {
  notifyAuthStateChange,
  onLogoutFormSubmit,
  reportMissingSession,
  resetTrackedUserSubject,
} from './auth-sync';
import { useUserProfile } from './user';

const alice = { sub: 'alice', tnt: 'a', name: 'Alice' };
const token = { accessToken: 'alice', scope: 'admin', expiresAt: 12345 };
const selectedKey = ['selected-token'];
const scopeError = new Error('Missing scope');
const emailError = new Error('Missing email');
type Props = { capture: (result: UseQueryResult<unknown>) => void };

function DisplayName({ capture }: Props) {
  const result = useUserProfile({
    initialData: alice,
    enabled: false,
    select: (user) => user?.name ?? 'Guest',
  });
  capture(result);
  return result.isSuccess ? result.data.toUpperCase() : 'loading';
}

function SelectedToken({ capture }: Props) {
  const result = useAccessToken({
    initialData: token,
    enabled: false,
    select: (data) => {
      if (!data.scope) throw scopeError;
      return data.accessToken;
    },
  });
  const raw = useAccessToken({ enabled: false });
  capture(result);
  return [
    result.status,
    result.data ?? 'empty',
    raw.data?.accessToken ?? 'empty',
  ].join('/');
}

function Role({ capture }: Props) {
  const result = useUserProfile({
    enabled: false,
    initialData: { ...alice, role: 'admin' },
    select: (user) => user && { id: user.sub, role: user.role },
    structuralSharing: (prev, next) => prev ?? next,
  });
  capture(result);
  return result.data?.role;
}

function Email({ capture }: Props) {
  const result = useUserProfile({
    enabled: false,
    initialData: { ...alice, email: 'alice@example.com' },
    select: (user) => {
      if (!user?.email) throw emailError;
      return user.email;
    },
  });
  capture(result);
  return [result.status, result.data ?? 'empty'].join('/');
}

function DefaultToken({ capture }: Props) {
  const result = useAccessToken<string, string[]>({
    queryKey: selectedKey,
    initialData: token,
    enabled: false,
  });
  capture(result);
  return [
    result.error === scopeError ? 'selector failed' : result.status,
    result.data ?? 'empty',
  ].join('/');
}

function SharedProfile({ capture }: Props) {
  const result = useUserProfile({
    queryKey: ['shared-profile'],
    enabled: false,
    select: (user) => user?.name ?? 'Guest',
    structuralSharing: (previous, incoming) => previous ?? incoming,
  });
  capture(result);
  return result.data;
}

function ActiveToken({ capture }: Props) {
  const result = useAccessToken({ queryKey: selectedKey, staleTime: Infinity });
  capture(result);
  return result.data?.accessToken ?? 'empty';
}

function SharedToken({ capture }: Props) {
  const result = useAccessToken({
    queryKey: selectedKey,
    enabled: false,
    notifyOnChangeProps: ['error'],
  });
  capture(result);
  return result.data?.accessToken ?? 'empty';
}

const selectToken = vi.fn((data: { accessToken: string }) => ({
  value: data.accessToken,
}));
const selectProfile = vi.fn((user: { sub: string } | undefined) => ({
  value: user?.sub,
}));

const changed = vi.fn();
function StableSelections({ capture }: Props) {
  const options = { enabled: false, structuralSharing: false } as const;
  const access = useAccessToken({
    ...options,
    initialData: token,
    select: selectToken,
  });
  const profile = useUserProfile({
    ...options,
    initialData: alice,
    select: selectProfile,
  });
  capture(access);
  useEffect(() => {
    changed(access.data, profile.data);
  }, [access.data, profile.data]);
  return access.data?.value;
}

describe('rendered auth hooks', () => {
  let current: UseQueryResult<unknown>;
  let client: QueryClient;
  let container: HTMLDivElement;
  let root: ReturnType<typeof createRoot>;

  beforeEach(() => {
    resetTrackedUserSubject();
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    container = document.createElement('div');
    root = createRoot(container);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    client.clear();
    vi.unstubAllGlobals();
  });

  async function render(component: (props: Props) => ReactNode) {
    await act(async () => {
      root.render(
        createElement(
          QueryClientProvider,
          { client },
          createElement(component, {
            capture: (result) => {
              current = result;
            },
          }),
        ),
      );
    });
  }

  async function update(callback: () => void | Promise<void>) {
    await act(async () => {
      await callback();
      // React Query batches subscriber notifications into the next task.
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
  }

  it('keeps stable selectors memoized until their input changes', async () => {
    selectToken.mockClear();
    selectProfile.mockClear();
    changed.mockClear();
    await render(StableSelections);
    await render(StableSelections);
    expect(changed).toHaveBeenCalledTimes(1);
    expect(selectToken).toHaveBeenCalledTimes(1);
    expect(selectProfile).toHaveBeenCalledTimes(1);
    vi.stubGlobal('fetch', async () =>
      Response.json({ ...token, accessToken: 'fresh' }),
    );
    await update(async () => {
      await current.refetch();
    });
    expect(changed).toHaveBeenCalledTimes(2);
    expect(current.data).toEqual({ value: 'fresh' });
    expect(selectProfile).toHaveBeenCalledTimes(1);
  });

  it.each(['logout', 'clear', 'identity-change'] as const)(
    'refreshes the same key after a preceding observer throws during %s',
    async (reason) => {
      client.setQueryData(selectedKey, token);
      const first = new QueryObserver(client, {
        queryKey: selectedKey,
        enabled: false,
      });
      const fail = vi.fn(() => {
        throw new Error('broken first subscriber');
      });
      const stop = first.subscribe(fail);
      try {
        await render(SharedToken);
        expect(container.textContent).toBe('alice');
        await update(() =>
          notifyAuthStateChange(
            reason,
            reason === 'identity-change' ? 'bob' : null,
          ),
        );
        expect(fail).toHaveBeenCalled();
        expect(client.getQueryData(selectedKey)).toBeUndefined();
        expect(container.textContent).toBe('empty');
        expect(current.data).toBeUndefined();
      } finally {
        stop();
      }
    },
  );

  it('refetches an active key when an earlier observer throws while clearing it', async () => {
    client.setQueryData(selectedKey, token);
    const first = new QueryObserver(client, {
      queryKey: selectedKey,
      enabled: false,
    });
    const stop = first.subscribe((result) => {
      if (result.isPending && !result.isFetching)
        throw new Error('failed on clear');
    });
    const fetch = vi.fn(async () =>
      Response.json({ ...token, accessToken: 'bob' }),
    );
    vi.stubGlobal('fetch', fetch);
    try {
      await render(ActiveToken);
      expect(container.textContent).toBe('alice');
      await update(() => notifyAuthStateChange('identity-change', 'bob'));
      expect(fetch).toHaveBeenCalledTimes(1);
      expect(container.textContent).toBe('bob');
    } finally {
      stop();
    }
  });

  it('discards a previous projection even when a throwing sibling interrupted logout', async () => {
    const queryKey = ['shared-profile'];
    client.setQueryData(queryKey, alice);
    const first = new QueryObserver(client, { queryKey, enabled: false });
    const stop = first.subscribe(() => {
      throw new Error('broken first subscriber');
    });
    try {
      await render(SharedProfile);
      expect(container.textContent).toBe('Alice');
      await update(() => notifyAuthStateChange('logout'));
      expect(client.getQueryData(queryKey)).toBeNull();
      expect(container.textContent).toBe('Guest');
    } finally {
      stop();
    }
  });

  it('runs a signed-out selector on a 401 and on logout', async () => {
    vi.stubGlobal('fetch', async () => new Response(null, { status: 401 }));
    await render(DisplayName);
    expect(container.textContent).toBe('ALICE');
    await update(async () => {
      expect((await current.refetch()).data).toBe('Guest');
    });
    expect(container.textContent).toBe('GUEST');
    await update(() => notifyAuthStateChange('logout'));
    expect(container.textContent).toBe('GUEST');
  });

  it.each(['logout', 'identity-change', 'clear'] as const)(
    'reports selector errors without exposing selected tokens after %s',
    async (reason) => {
      vi.stubGlobal('fetch', async () =>
        Response.json({ accessToken: 'bob', expiresAt: 12345 }),
      );
      await render(SelectedToken);
      expect(container.textContent).toBe('success/alice/alice');
      const refetch = current.refetch;
      await update(() =>
        notifyAuthStateChange(
          reason,
          reason === 'identity-change' ? 'bob' : null,
          undefined,
          { pending: false, sessionMissing: true },
        ),
      );
      expect(container.textContent).toBe('pending/empty/empty');
      await update(async () => {
        const next = await current.refetch();
        expect(next.error).toBe(scopeError);
        expect(next.data).toBeUndefined();
      });
      expect(container.textContent).toBe('error/empty/bob');
      expect(current.refetch).toBe(refetch);
      await update(async () => {
        await expect(refetch({ throwOnError: true })).rejects.toBe(scopeError);
      });
    },
  );

  it('notifies error-only subscribers when a selector fails or recovers', async () => {
    client.setQueryDefaults(selectedKey, {
      notifyOnChangeProps: () => ['error'],
      select: (input) => {
        const data = input as typeof token;
        if (!data.scope) throw scopeError;
        return data.accessToken;
      },
    });
    await render(DefaultToken);
    expect(container.textContent).toBe('success/alice');
    await update(() => {
      client.setQueryData(selectedKey, { ...token, scope: '' });
    });
    expect(container.textContent).toBe('selector failed/empty');
    await update(() => {
      client.setQueryData(selectedKey, token);
    });
    expect(container.textContent).toBe('success/alice');
  });

  it('honors the query client error boundary policy for selector errors', async () => {
    client.setQueryDefaults(selectedKey, {
      throwOnError: (error) => error === scopeError,
      select: () => {
        throw scopeError;
      },
    });
    await expect(render(DefaultToken)).rejects.toBe(scopeError);
  });

  it('renders the new tenant role when a cache subscriber cancels queries on an empty profile', async () => {
    vi.stubGlobal('fetch', async () =>
      Response.json({ user: { ...alice, tnt: 'b', role: 'member' } }),
    );
    await render(Role);
    expect(container.textContent).toBe('admin');
    const off = client.getQueryCache().subscribe(({ query }) => {
      if (query.state.data == null) void client.cancelQueries();
    });
    try {
      await update(async () => {
        await current.refetch();
      });
      expect(container.textContent).toBe('member');
    } finally {
      off();
    }
  });

  it('isolates a failing profile selector from the outgoing email and recovers on the next account', async () => {
    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        .mockResolvedValueOnce(Response.json({ user: { sub: 'bob' } }))
        .mockResolvedValueOnce(
          Response.json({ user: { sub: 'carol', email: 'carol@example.com' } }),
        ),
    );
    await render(Email);
    expect(container.textContent).toBe('success/alice@example.com');
    await update(async () => {
      const next = await current.refetch();
      expect(next.error).toBe(emailError);
      expect(next.data).toBeUndefined();
    });
    expect(container.textContent).toBe('error/empty');
    await update(async () => {
      await current.refetch();
    });
    expect(container.textContent).toBe('success/carol@example.com');
  });

  it.each([false, true])(
    'handles a terminal error followed by a failed default selector (cancel on clear: %s)',
    async (cancel) => {
      const select = vi.fn((input: unknown) => {
        const data = input as typeof token;
        if (!data.scope) throw scopeError;
        return data.accessToken;
      });
      client.setQueryDefaults(selectedKey, { select });
      vi.stubGlobal(
        'fetch',
        vi
          .fn()
          .mockResolvedValueOnce(
            Response.json({ error: 'ERR_MISSING_SESSION' }, { status: 401 }),
          )
          .mockResolvedValueOnce(
            Response.json({ accessToken: 'bob', expiresAt: 12345 }),
          ),
      );
      await render(DefaultToken);
      expect(container.textContent).toBe('success/alice');
      const seen: unknown[] = [];
      let cleared = false;
      const off = client.getQueryCache().subscribe(({ query }) => {
        if (query.state.data == null && !cleared) {
          cleared = true;
          if (cancel) void client.cancelQueries();
        }
        if (cleared) seen.push(query.state.data);
      });
      try {
        await update(async () => {
          expect((await current.refetch()).data).toBeUndefined();
        });
        expect(cleared).toBe(true);
        expect(seen).not.toContainEqual(token);
        expect(client.getQueryData(selectedKey)).toBeUndefined();
        await update(async () => {
          expect((await current.refetch()).data).toBeUndefined();
        });
        expect(container.textContent).toBe('selector failed/empty');
        expect(select).not.toHaveBeenCalledWith(null);
      } finally {
        off();
      }
    },
  );

  it('applies QueryClient default select in useUserProfile', async () => {
    client.setQueryDefaults(defaultSelectProfileKey, {
      select: (user: unknown) =>
        (user as { name?: string } | undefined)?.name ?? 'guest',
    });
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(Response.json({ user: alice })),
    );

    await render(DefaultSelectProfile);
    await update(async () => {
      await vi.waitFor(() => {
        expect(container.textContent).toBe('Alice');
      });
    });
  });

  it('clears stale credentials written and logged out between render and passive useEffect', async () => {
    // Advance authGeneration to 1 before mounting the custom token hook.
    notifyAuthStateChange('logout', null);
    gapClient = client;

    await render(GapParent);
    expect(container.textContent).toBe('empty');
    expect(client.getQueryData(gapTokenKey)).toBeUndefined();
  });

  it('isolates sequential SSR requests without cross-request wipes or BroadcastChannel leaks', async () => {
    const channelCtor = vi.fn();
    vi.stubGlobal('BroadcastChannel', channelCtor);

    const users = [
      { sub: 'alice', tnt: 't', name: 'Alice', token: 'tok-alice' },
      { sub: 'bob', tnt: 't', name: 'Bob', token: 'tok-bob' },
      { sub: 'carol', tnt: 't', name: 'Carol', token: 'tok-carol' },
      { sub: 'dave', tnt: 't', name: 'Dave', token: 'tok-dave' },
    ];

    for (const u of users) {
      const ssrClient = new QueryClient({
        defaultOptions: { queries: { retry: false } },
      });
      const html = renderToString(
        createElement(
          QueryClientProvider,
          { client: ssrClient },
          createElement(SsrUserAndToken, {
            user: { sub: u.sub, tnt: u.tnt, name: u.name },
            accessToken: u.token,
          }),
        ),
      );
      expect(html).toContain(`${u.name}:${u.token}`);
    }

    // SSR rendering must never open BroadcastChannel handles.
    expect(channelCtor).not.toHaveBeenCalled();

    // Client render immediately after SSR still preserves initialData cleanly.
    const bobClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const prevClient = client;
    client = bobClient;
    try {
      await render(SsrBobClient);
      expect(container.textContent).toBe('Bob:tok-bob');
    } finally {
      client = prevClient;
    }
  });

  it('does not wipe freshly refetched queries or regress signed-out Guest UI when pending logout expires or clears', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      let tokenResult!: UseQueryResult<unknown>;
      vi.stubGlobal(
        'fetch',
        vi.fn().mockResolvedValueOnce(
          Response.json({
            accessToken: 'recovered-after-timeout',
            expiresAt: 999999,
          }),
        ),
      );

      await render(() =>
        createElement(PostLogoutRecoveryHarness, {
          captureToken: (result: UseQueryResult<unknown>) => {
            tokenResult = result;
          },
        }),
      );

      await update(() => {
        onLogoutFormSubmit();
      });
      expect(container.textContent).toBe('Guest|empty');

      // Advance past the 10s pending-logout window and force a re-render + refetch.
      vi.advanceTimersByTime(10_001);
      await update(async () => {
        await tokenResult.refetch();
      });
      // Guest stays in success state and the freshly fetched token is preserved.
      expect(container.textContent).toBe('Guest|recovered-after-timeout');
      expect(
        client.getQueryData([
          'mondo-auth',
          'access-token',
          '/auth/access-token',
          undefined,
          undefined,
          undefined,
          undefined,
        ]),
      ).toMatchObject({ accessToken: 'recovered-after-timeout' });

      // Scenario 2: confirmed 401 -> pending logout for alice -> bob signs in (clearLogoutPending).
      let profileResult!: UseQueryResult<unknown>;
      vi.stubGlobal(
        'fetch',
        vi
          .fn()
          .mockResolvedValueOnce(
            Response.json({ user: { sub: 'bob', tnt: 't', name: 'Bob' } }),
          ),
      );
      await render(() =>
        createElement(PostLogoutProfileHarness, {
          captureProfile: (result: UseQueryResult<unknown>) => {
            profileResult = result;
          },
        }),
      );
      await update(() => {
        reportMissingSession();
        notifyAuthStateChange('logout', 'alice');
      });
      await update(async () => {
        await profileResult.refetch();
      });
      expect(container.textContent).toBe('Bob');
    } finally {
      vi.useRealTimers();
    }
  });
});

function PostLogoutRecoveryHarness({
  captureToken,
}: {
  captureToken: (result: UseQueryResult<unknown>) => void;
}) {
  const profile = useUserProfile({
    enabled: false,
    select: (user) =>
      (user as { name?: string } | null | undefined)?.name ?? 'Guest',
  });
  const tok = useAccessToken({ enabled: false });
  captureToken(tok);
  return createElement(
    'div',
    null,
    `${profile.isSuccess ? profile.data : profile.status}|${tok.data?.accessToken ?? 'empty'}`,
  );
}

function PostLogoutProfileHarness({
  captureProfile,
}: {
  captureProfile: (result: UseQueryResult<unknown>) => void;
}) {
  const profile = useUserProfile({ enabled: false });
  captureProfile(profile);
  return createElement(
    'div',
    null,
    (profile.data as { name?: string } | null | undefined)?.name ??
      profile.status,
  );
}

function SsrUserAndToken({
  user,
  accessToken,
}: {
  user: { sub: string; tnt: string; name: string };
  accessToken: string;
}) {
  const profile = useUserProfile({ initialData: user, enabled: false });
  const tok = useAccessToken({
    initialData: { accessToken, expiresAt: 99999 },
    enabled: false,
  });
  return createElement(
    'div',
    null,
    `${profile.data?.name ?? 'none'}:${tok.data?.accessToken ?? 'none'}`,
  );
}

function SsrBobClient() {
  return createElement(SsrUserAndToken, {
    user: { sub: 'bob', tnt: 't', name: 'Bob' },
    accessToken: 'tok-bob',
  });
}

const defaultSelectProfileKey = ['custom-profile-default-select'] as const;
const gapTokenKey = ['gap-token'] as const;
let gapClient: QueryClient;

function DefaultSelectProfile() {
  const result = useUserProfile<
    Record<string, unknown>,
    string,
    typeof defaultSelectProfileKey
  >({
    queryKey: defaultSelectProfileKey,
    staleTime: Number.POSITIVE_INFINITY,
  });
  return createElement('div', null, result.data ?? 'loading');
}

function GapChild() {
  useEffect(() => {
    gapClient.setQueryData(gapTokenKey, {
      accessToken: 'stale-alice',
      expiresAt: 999,
    });
    notifyAuthStateChange('logout', null);
  }, []);
  return null;
}

function GapParent() {
  const result = useAccessToken({
    queryKey: gapTokenKey,
    staleTime: Number.POSITIVE_INFINITY,
    enabled: false,
  });
  return createElement(
    'div',
    null,
    result.data?.accessToken ?? 'empty',
    createElement(GapChild),
  );
}
