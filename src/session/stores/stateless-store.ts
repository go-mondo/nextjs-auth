import type { Config } from '../../config/types';
import { randomUUID } from '../../crypto/hash';
import { getSecretKeyring } from '../../crypto/secrets';
import type { CookieProvider, CookieStore } from '../../http/cookies';
import {
  isRefreshLineageInvalidated,
  RefreshGrantInvalidatedError,
} from '../../oauth/refresh-grant-queue';
import { MAX_CONCURRENT_TRANSACTIONS } from '../../transactions/store';
import { Session } from '../model';
import type {
  Claims,
  SessionAuthentication,
  SessionAuthorization,
  SessionInterface,
} from '../types';
import { AbstractSessionStore } from './abstract-store';
import {
  clearOverlayBackup,
  computeLoginTag,
  computeOverlayBinding,
  forgetOverlay,
  getBackup,
  isOverlayForgotten,
  isPredecessorBinding,
  linkTagPredecessors,
  NO_PREVIOUS_LOGIN,
  overlayState,
  rememberOverlay,
  rememberPredecessor,
  rememberTagPredecessor,
} from './overlay-state';
import {
  AUTH_COOKIE_HEADER_LIMIT_BYTES,
  cookieHeaderBytes,
  cookiePairsHeaderBytes,
  MAX_PIECES,
  REFRESH_COOKIE_HEADER_LIMIT_BYTES,
  REFRESH_ROTATION_RESERVE_BYTES,
  SESSION_COOKIE_HEADER_LIMIT_BYTES,
  SealedCookies,
  type SealedCookieWrites,
  sessionOverlays,
  TOUCH_COOKIE_HEADER_LIMIT_BYTES,
  withOverlayReserves,
} from './sealed-cookies';
import type { SessionStoreInterface } from './types';

type BaseCookieType = 'Session' | 'Authorization' | 'Authentication';
type OverlayCookieType = 'Touch' | 'Refresh';
type CookieType = BaseCookieType | OverlayCookieType;

const BASE_COOKIE_TYPES: readonly BaseCookieType[] = [
  'Session',
  'Authorization',
  'Authentication',
];

const OVERLAY_COOKIE_TYPES: readonly OverlayCookieType[] = ['Touch', 'Refresh'];

type ExpectedParts = {
  authorization: boolean;
  authentication: boolean;
};

type StoredSessionPart<UserClaims extends Claims> =
  SessionInterface<UserClaims> & {
    extensions?: Record<string, unknown>;
  };

type StoredTouchOverlay = [updatedAt: number, expiresAt: number];
// When a grant cannot be cached in full, retain the rotation and only
// reuse the original access token if this grant left it unchanged.
type Rotation = { token: string; reuseBase?: true };
type StoredRefreshOverlay = SessionAuthorization | Rotation;
type Overlay<T> = { b: string; d: T; revision?: number };
// The callback did not see the previous session. Recheck slot placement on
// the first same-site request, without increasing the size of the slot code.
const RECHECK_REFRESH_SLOT = 4;

type SealedPartEnvelope<T> = {
  v: 1;
  sid: string;
  part: CookieType;
  iss: string;
  cid: string;
  /** Expected parts, compacted when a callback needs a placement tag. */
  parts?: ExpectedParts;
  p?: number;
  /** Placement tag of the immediately preceding login, if known. */
  prev?: string;
  /** Legacy shared slot. */
  slot?: number;
  /** One digit for both slots, so the base cookie size is independent of history. */
  s?: number;
  data: T;
};

function decodeSlots(
  envelope: Pick<SealedPartEnvelope<unknown>, 's' | 'slot'>,
) {
  const code = envelope.s ?? (envelope.slot === 1 ? 3 : 0);
  return { slot: code & 1, refreshSlot: (code >> 1) & 1 };
}

// Alternating slots use the same parity calculation in both directions.
function refreshSlotAt(slot: number, revision: number) {
  return (slot + revision - 1) % 2;
}

/**
 * Creates the default stateless session store.
 *
 * @param config - Validated auth configuration.
 * @param cookies - Cookie access for this operation.
 */
export function sessionStoreFactory<UserClaims extends Claims>(
  config: Config,
  cookies: CookieProvider,
): SessionStoreInterface<UserClaims> {
  return new NewStatelessSessionStore(config, cookies);
}

/**
 * Stateless session store backed by three base sealed cookies (`Session`,
 * `Authorization`, `Authentication`) plus two fixed slots for each type
 * of `sid`-bound update (`Touch` and `Refresh`).
 *
 * Isolating `_touch()` and `updateAuthorization()` into `sid`-bound overlays
 * prevents a delayed touch or token refresh from a prior login from overwriting
 * a replacement login's base cookies, while keeping base mixed-`sid` tampering
 * strictly rejected and capping all four cookie classes statically within
 * {@link AUTH_COOKIE_HEADER_LIMIT_BYTES}.
 */
export class NewStatelessSessionStore<
  UserClaims extends Claims,
> extends AbstractSessionStore<UserClaims> {
  private readonly cookieName: string;
  private readonly sealed: SealedCookies;

  constructor(
    config: Config,
    private readonly cookieStore: CookieProvider,
  ) {
    super(config);

    this.cookieName = config.session.name;
    // Align cookie lifetime with the configured bounded absolute duration.
    const sealTtl = config.session.absoluteDuration + 60;
    this.sealed = new SealedCookies(
      getSecretKeyring(config),
      config.session.cookie,
      sealTtl,
    );
  }

  async _get(): Promise<Session<UserClaims> | undefined> {
    const cookies = await this.cookieStore();
    const sessionName = this.name('Session');
    const authzName = this.name('Authorization');
    const authnName = this.name('Authentication');
    const hasAuthz = this.sealed.has(cookies, authzName);
    const hasAuthn = this.sealed.has(cookies, authnName);
    const [sessionEnv, authorizationEnv, authenticationEnv] = await Promise.all(
      [
        this.sealed.read<SealedPartEnvelope<StoredSessionPart<UserClaims>>>(
          cookies,
          sessionName,
        ),
        hasAuthz
          ? this.sealed.read<SealedPartEnvelope<SessionAuthorization>>(
              cookies,
              authzName,
            )
          : Promise.resolve(undefined),
        hasAuthn
          ? this.sealed.read<SealedPartEnvelope<SessionAuthentication>>(
              cookies,
              authnName,
            )
          : Promise.resolve(undefined),
      ],
    );

    if (!this.isValidEnvelope(sessionEnv, 'Session')) {
      return undefined;
    }

    const { sid, p } = sessionEnv;
    const parts =
      p === undefined
        ? sessionEnv.parts
        : {
            authorization: Boolean(p & 1),
            authentication: Boolean(p & 2),
          };
    if (!parts) return undefined;

    let authorization: SessionAuthorization | undefined;
    if (parts.authorization) {
      if (
        !hasAuthz ||
        !this.isValidEnvelope(authorizationEnv, 'Authorization', sid) ||
        !authorizationEnv.data
      ) {
        return undefined;
      }
      authorization = authorizationEnv.data;
    } else if (hasAuthz) {
      // Unexpected authorization cookie present alongside a session that expects none.
      return undefined;
    }

    let authentication: SessionAuthentication | undefined;
    if (parts.authentication) {
      if (
        !hasAuthn ||
        !this.isValidEnvelope(authenticationEnv, 'Authentication', sid) ||
        !authenticationEnv.data
      ) {
        return undefined;
      }
      authentication = authenticationEnv.data;
    } else if (hasAuthn) {
      // Unexpected authentication cookie present alongside a session that expects none.
      return undefined;
    }

    const [touchOverlay, refreshOverlay] = await Promise.all([
      this.readOverlay<StoredTouchOverlay>(cookies, 'Touch', sid, {
        previousTag: sessionEnv.prev,
      }),
      this.readOverlay<StoredRefreshOverlay>(cookies, 'Refresh', sid, {
        recheck: Boolean((sessionEnv.s ?? 0) & RECHECK_REFRESH_SLOT),
        previousTag: sessionEnv.prev,
      }),
    ]);
    const touch = touchOverlay.value?.d;
    const refresh = refreshOverlay.value?.d;
    let { updatedAt, expiresAt } = sessionEnv.data;
    if (touch && touch[0] >= updatedAt) {
      [updatedAt, expiresAt] = touch;
    }
    if (authorization && refresh) {
      if ('token' in refresh) {
        authorization = refresh.reuseBase
          ? { ...authorization, refreshToken: refresh.token }
          : { accessToken: '', expiresAt: 0, refreshToken: refresh.token };
      } else {
        authorization = refresh;
      }
    }

    const session = new Session({
      ...sessionEnv.data,
      updatedAt,
      expiresAt,
      authorization,
      authentication,
      sid,
    });
    const state = overlayState(session);
    Object.assign(state, decodeSlots(sessionEnv));
    state.refreshSlot = refreshOverlay.firstRefreshSlot ?? state.refreshSlot;
    state.revision = refreshOverlay.value?.revision ?? 0;
    state.visibleRevision = refreshOverlay.visibleRevision;
    return session;
  }

  async replacementSlots(
    cookies: CookieStore,
    options?: { recordTag?: boolean },
  ) {
    // Touch always uses the same slot, while refresh alternates. Reserve the
    // previous login's next write based only on cookies the browser has seen.
    const previous = await this.currentEnvelope(cookies);
    if (!previous) return undefined;
    const visible = await this.readOverlay<StoredRefreshOverlay>(
      cookies,
      'Refresh',
      previous.sid,
      {
        recover: false,
        recheck: Boolean((previous.s ?? 0) & RECHECK_REFRESH_SLOT),
        previousTag: previous.prev,
      },
    ).catch(() => undefined);
    const { slot, refreshSlot } = decodeSlots(previous);
    const first = visible?.firstRefreshSlot ?? refreshSlot;
    const nextRefresh = (first + (visible?.value?.revision ?? 0) + 1) % 2;
    const previousTag = computeLoginTag(this.config, previous.sid);
    if (options?.recordTag !== false) {
      const previousRefreshBinding = this.overlayBinding(
        'Refresh',
        previous.sid,
      );
      const previousTouchBinding = this.overlayBinding('Touch', previous.sid);
      rememberTagPredecessor(
        this.config,
        previousTag,
        previousTouchBinding,
        previousRefreshBinding,
      );
    }
    return {
      slots: 1 - slot + 2 * nextRefresh,
      previousTag,
      previousSid: previous.sid,
    };
  }

  async _set(payload: Session<UserClaims>): Promise<void> {
    const cookies = await this.cookieStore();
    const state = overlayState(payload);
    // Prefer the most recent visible session over the login-time snapshot.
    const current = await this.replacementSlots(cookies, { recordTag: false });
    const sid =
      payload.sid && payload.sid !== current?.previousSid
        ? payload.sid
        : randomUUID();
    payload.sid = sid;
    for (const type of OVERLAY_COOKIE_TYPES) {
      clearOverlayBackup(this.config, this.overlayBinding(type, sid));
    }
    const slots =
      current?.slots ??
      (state.loginSlots === undefined
        ? 0
        : state.loginSlots | RECHECK_REFRESH_SLOT);
    Object.assign(state, decodeSlots({ s: slots }));
    state.revision = 0;
    state.visibleRevision = undefined;

    const {
      user,
      issuedAt,
      updatedAt,
      expiresAt,
      authorization,
      authentication,
      extensions,
    } = payload;

    const partsMeta: ExpectedParts = {
      authorization: Boolean(authorization),
      authentication: Boolean(authentication),
    };

    const sessionData: StoredSessionPart<UserClaims> = {
      user,
      issuedAt,
      updatedAt,
      expiresAt,
      ...(extensions && Object.keys(extensions).length > 0
        ? { extensions }
        : {}),
    };

    const [sessionWrites, authzWrites, authnWrites] = await Promise.all([
      this.sealed.plan(
        cookies,
        this.name('Session'),
        {
          ...this.wrap('Session', sid, sessionData),
          s: slots,
          // Always compact presence flags and store a fixed-width predecessor
          // login tag so base cookie size is invariant and multi-worker
          // replacement recovery works for both query and form_post logins.
          p:
            Number(partsMeta.authorization) +
            2 * Number(partsMeta.authentication),
          prev: current?.previousTag ?? state.previousTag ?? NO_PREVIOUS_LOGIN,
        },
        { clearUnseenPieces: true },
      ),
      authorization
        ? this.sealed.plan(
            cookies,
            this.name('Authorization'),
            this.wrap('Authorization', sid, authorization),
            { clearUnseenPieces: true },
          )
        : Promise.resolve(
            this.sealed.clear(cookies, this.name('Authorization'), {
              clearUnseenPieces: true,
            }),
          ),
      authentication
        ? this.sealed.plan(
            cookies,
            this.name('Authentication'),
            this.wrap('Authentication', sid, authentication),
            { clearUnseenPieces: true },
          )
        : Promise.resolve(
            this.sealed.clear(cookies, this.name('Authentication'), {
              clearUnseenPieces: true,
            }),
          ),
    ]);

    const baseWrites = [...sessionWrites, ...authzWrites, ...authnWrites];
    this.assertBaseSessionBudget(cookies, baseWrites);
    // Reject an unusable configuration before replacing a working session.
    if (this.config.session.idleDuration !== false) {
      await this.planOverlay(cookies, 'Touch', sid, state.slot, [
        updatedAt,
        expiresAt,
      ]);
    }
    if (authorization?.refreshToken) {
      await this.planOverlay(
        cookies,
        'Refresh',
        sid,
        state.refreshSlot,
        {
          token: authorization.refreshToken,
          reuseBase: true,
        },
        Number.MAX_SAFE_INTEGER,
      );
    }
    const overlayClears = this.clearOverlays(cookies);
    const legacyClears = current?.previousSid
      ? this.clearLegacyOverlays(cookies, current.previousSid, overlayClears)
      : [];
    this.write(cookies, [...baseWrites, ...overlayClears, ...legacyClears]);
    if (current?.previousSid) {
      for (const type of OVERLAY_COOKIE_TYPES) {
        rememberPredecessor(
          this.config,
          this.overlayBinding(type, sid),
          this.overlayBinding(type, current.previousSid),
        );
      }
    } else if (state.previousTag && state.previousTag !== NO_PREVIOUS_LOGIN) {
      for (const type of OVERLAY_COOKIE_TYPES) {
        linkTagPredecessors(
          this.config,
          state.previousTag,
          type,
          this.overlayBinding(type, sid),
        );
      }
    }
  }

  protected override async _touch(payload: Session<UserClaims>): Promise<void> {
    if (!payload.sid) return this._set(payload);
    const cookies = await this.cookieStore();
    const writes = await this.planOverlay(
      cookies,
      'Touch',
      payload.sid,
      overlayState(payload).slot,
      [payload.updatedAt, payload.expiresAt],
    );
    this.writeOverlay(
      cookies,
      'Touch',
      payload.sid,
      writes,
      payload.updatedAt,
      payload.issuedAt,
    );
  }

  async updateAuthorization(payload: Session<UserClaims>): Promise<void> {
    const cookies = await this.cookieStore();
    if (
      (payload.sid &&
        isOverlayForgotten(
          this.config,
          this.overlayBinding('Refresh', payload.sid),
        )) ||
      (payload.authorization?.refreshToken &&
        isRefreshLineageInvalidated(
          this.config,
          payload.authorization.refreshToken,
        ))
    ) {
      throw new RefreshGrantInvalidatedError();
    }
    if (
      !payload.sid ||
      !payload.authorization ||
      !this.sealed.has(cookies, this.name('Authorization'))
    ) {
      return this.set(payload);
    }
    const state = overlayState(payload);
    const revision = state.grantRevision ?? state.revision + 1;
    let update: StoredRefreshOverlay = payload.authorization;
    if (revision > state.revision + 1) {
      const binding = this.overlayBinding('Refresh', payload.sid);
      const prior = getBackup(this.config, binding);
      // Queued requests can see different outgoing cookies after form_post.
      // Use the placement already committed for this login when available.
      if (
        prior &&
        prior.revision > state.revision &&
        prior.revision < revision
      ) {
        state.refreshSlot = refreshSlotAt(
          prior.name.endsWith('.1') ? 1 : 0,
          prior.revision,
        );
        // Rotation-only grants must also carry forward a newer default token.
        if (state.rotationOnly && update.refreshToken) {
          const saved = await this.sealed.unseal<Overlay<StoredRefreshOverlay>>(
            prior.seal,
          );
          if (saved?.b === binding) {
            update =
              'token' in saved.d
                ? { ...saved.d, token: update.refreshToken }
                : { ...saved.d, refreshToken: update.refreshToken };
          }
        }
      }
    }
    const writes = await this.planOverlay(
      cookies,
      'Refresh',
      payload.sid,
      refreshSlotAt(state.refreshSlot, revision),
      update,
      revision,
    );
    this.writeOverlay(
      cookies,
      'Refresh',
      payload.sid,
      writes,
      revision,
      payload.issuedAt,
      state.visibleRevision ?? state.revision,
      payload.authorization.refreshToken,
    );
    state.revision = revision;
    state.visibleRevision = undefined;
    state.grantRevision = undefined;
    state.rotationOnly = undefined;
  }

  async _delete(): Promise<void> {
    const cookies = await this.cookieStore();
    const current = await this.currentEnvelope(cookies);
    if (current) {
      for (const type of OVERLAY_COOKIE_TYPES) {
        forgetOverlay(this.config, this.overlayBinding(type, current.sid));
      }
    }
    const overlayClears = this.clearOverlays(cookies);
    const legacyClears = current
      ? this.clearLegacyOverlays(cookies, current.sid, overlayClears)
      : [];
    this.write(cookies, [
      ...BASE_COOKIE_TYPES.flatMap((type) =>
        this.sealed.clear(cookies, this.name(type)),
      ),
      ...overlayClears,
      ...legacyClears,
    ]);
  }

  private clearLegacyOverlays(
    cookies: CookieStore,
    sid: string,
    existingClears: SealedCookieWrites,
  ): SealedCookieWrites {
    const clearedNames = new Set(existingClears.map(([name]) => name));
    const writes: SealedCookieWrites = [];
    for (const type of OVERLAY_COOKIE_TYPES) {
      const legacyName = `${this.name(type)}.${this.overlayBinding(type, sid).slice(0, 22)}`;
      if (!clearedNames.has(legacyName) && cookies.get(legacyName)?.value) {
        writes.push(...this.sealed.clear(cookies, legacyName));
      }
    }
    return writes;
  }

  private async currentEnvelope(cookies: CookieStore) {
    // A malformed outgoing session must not prevent login or logout.
    const current = await this.sealed
      .read<SealedPartEnvelope<unknown>>(cookies, this.name('Session'))
      .catch(() => undefined);
    return this.isValidEnvelope(current, 'Session') ? current : undefined;
  }

  private overlayBinding(type: OverlayCookieType, sid: string) {
    return computeOverlayBinding(this.config, type, sid);
  }

  private async readOverlay<T>(
    cookies: CookieStore,
    type: OverlayCookieType,
    sid: string,
    {
      recover = true,
      recheck = false,
      previousTag,
    }: {
      recover?: boolean;
      recheck?: boolean;
      previousTag?: string;
    } = {},
  ): Promise<{
    value?: Overlay<T>;
    firstRefreshSlot?: number;
    visibleRevision?: number;
  }> {
    const binding = this.overlayBinding(type, sid);
    const prefix = this.name(type);
    const backup = recover ? getBackup(this.config, binding) : undefined;
    const candidates = await Promise.all(
      [`${prefix}.0`, `${prefix}.1`, `${prefix}.${binding.slice(0, 22)}`].map(
        async (name) => {
          const seal = cookies.get(name)?.value;
          if (!seal) return undefined;
          const value = await this.sealed.unseal<Overlay<T>>(seal);
          if (!value || typeof value.b !== 'string' || !value.d)
            return undefined;
          return { name, value };
        },
      ),
    );
    let latest: Overlay<T> | undefined;
    let latestName: string | undefined;
    for (const candidate of candidates) {
      const entry = candidate?.value;
      if (entry?.b !== binding) continue;
      if (
        !latest ||
        this.overlayRevision(entry) > this.overlayRevision(latest)
      ) {
        latest = entry;
        latestName = candidate?.name;
      }
    }
    // Recovery can advance the grant input, but cannot change which earlier
    // responses had reached the browser when this request began.
    const visibleRevision = latest?.revision ?? 0;
    // Only recover a reused slot. A missing cookie or a lone old rotation
    // cannot be exchanged for the worker's newest credential.
    if (backup && (!latest || this.overlayRevision(latest) < backup.revision)) {
      const occupied = candidates.find(
        (entry) => entry?.name === backup.name,
      )?.value;
      // Each slot may have been overwritten by a different burst. Require
      // two distinct sealed revisions of this login, each independently
      // covered by a retained overlap. Sequential grants are not evidence.
      const revisions = new Set(
        candidates.flatMap((candidate) => {
          const entry = candidate?.value;
          const revision = entry?.revision;
          return entry?.b === binding &&
            revision !== undefined &&
            backup.overlaps?.some(
              ({ after, through }) => revision > after && revision <= through,
            )
            ? [revision]
            : [];
        }),
      );
      const isPredecessor =
        occupied !== undefined &&
        occupied.b !== binding &&
        isPredecessorBinding(this.config, binding, occupied.b, previousTag);
      const isSameLoginOverlap =
        occupied !== undefined &&
        occupied.b === binding &&
        (type === 'Touch' ||
          revisions.size >= 2 ||
          (latest !== undefined &&
            this.overlayRevision(latest) === backup.revision - 1));
      if (isPredecessor || isSameLoginOverlap) {
        const saved = await this.sealed.unseal<Overlay<T>>(backup.seal);
        if (saved?.b === binding) {
          latest = saved;
          latestName = backup.name;
        }
      }
    }
    if (type === 'Refresh') {
      // Continue alternating from the actual slot chosen on the first write.
      const slot = candidates.findIndex(
        (candidate) => candidate?.name === latestName,
      );
      if (latest?.revision && (slot === 0 || slot === 1)) {
        return {
          value: latest,
          firstRefreshSlot: refreshSlotAt(slot, latest.revision),
          visibleRevision,
        };
      }
      if (!latest && recheck) {
        // A previous login may have rotated while the browser was at the
        // issuer. Reuse its most recently written slot, leaving the other
        // available for its next delayed response. Never use its credentials.
        // Different logins can each occupy one slot. Compare revisions only
        // within the preceding login, never across unrelated bindings.
        const previous = (entry?: Overlay<T>) =>
          !previousTag || entry?.b.startsWith(previousTag) ? entry : undefined;
        const left = previous(candidates[0]?.value);
        const right = previous(candidates[1]?.value);
        if (left?.revision && !right) return { firstRefreshSlot: 0 };
        if (right?.revision && !left) return { firstRefreshSlot: 1 };
        if (left?.revision && right?.revision && left.b === right.b) {
          return { firstRefreshSlot: left.revision > right.revision ? 0 : 1 };
        }
      }
    }
    return { value: latest };
  }

  private overlayRevision<T>(entry: Overlay<T>): number {
    return entry.revision ?? (Array.isArray(entry.d) ? entry.d[0] : 0);
  }

  private async planOverlay(
    cookies: CookieStore,
    type: OverlayCookieType,
    sid: string,
    slot: number,
    data: StoredTouchOverlay | StoredRefreshOverlay,
    revision?: number,
  ): Promise<SealedCookieWrites> {
    const name = `${this.name(type)}.${slot}`;
    const binding = this.overlayBinding(type, sid);
    const limit =
      type === 'Touch'
        ? TOUCH_COOKIE_HEADER_LIMIT_BYTES
        : REFRESH_COOKIE_HEADER_LIMIT_BYTES;
    const plan = (value: typeof data) =>
      this.sealed.plan(cookies, name, { b: binding, d: value, revision });
    const isSingleCookie = (planned: SealedCookieWrites) =>
      Boolean(planned[0]?.[1]) &&
      !planned.some(
        ([cookieName, value]) => value && cookieName !== planned[0]?.[0],
      );

    // Skip sealing a full grant that is already larger than either the
    // single-cookie refresh cap or the remaining combined Cookie header budget.
    // A resource grant may rotate credentials while keeping the sign-in token.
    let writes: SealedCookieWrites;
    if ('accessToken' in data && data.refreshToken) {
      // Hold back room for a missing Touch overlay, the opposite alternating
      // Refresh slot (at least a rotation-only seal for this refresh token),
      // and a minimal login transaction so optional full-token caching cannot
      // crowd out subsequent touches, refreshes, or a fresh login.
      const rotationReserve = Math.max(
        REFRESH_ROTATION_RESERVE_BYTES,
        name.length +
          1 +
          430 +
          Math.ceil((JSON.stringify(data.refreshToken).length * 4) / 3),
      );
      const otherBytes = cookiePairsHeaderBytes(
        withOverlayReserves(
          this.otherAuthCookiePairs(cookies, name),
          this.cookieName,
          {
            touch: this.config.session.idleDuration !== false,
            refresh: rotationReserve,
            transaction: { name: this.config.transaction.name },
          },
        ),
      );
      const availableForFull = Math.min(
        limit,
        AUTH_COOKIE_HEADER_LIMIT_BYTES - otherBytes - (otherBytes > 0 ? 2 : 0),
      );
      if (JSON.stringify(data).length <= availableForFull) {
        const full = await plan(data);
        if (
          isSingleCookie(full) &&
          cookieHeaderBytes(full) <= availableForFull
        ) {
          return full;
        }
      }
      const base = await this.sealed.read<
        SealedPartEnvelope<SessionAuthorization>
      >(cookies, this.name('Authorization'));
      const reuseBase =
        this.isValidEnvelope(base, 'Authorization', sid) &&
        data.accessToken === base.data.accessToken &&
        data.expiresAt === base.data.expiresAt &&
        data.scope === base.data.scope &&
        data.type === base.data.type;
      writes = await plan(
        reuseBase
          ? { token: data.refreshToken, reuseBase: true }
          : { token: data.refreshToken },
      );
    } else {
      writes = await plan(data);
    }
    const bytes = cookieHeaderBytes(writes);
    if (bytes > limit) {
      throw new Error(
        `The session's ${type} cookie needs ${bytes} bytes of a request's Cookie header, more than ${limit}.`,
      );
    }
    if (!isSingleCookie(writes)) {
      throw new Error('Session updates must fit in one cookie.');
    }
    return writes;
  }

  private clearOverlays(cookies: CookieStore): SealedCookieWrites {
    return sessionOverlays(cookies, this.cookieName).flatMap(({ name }) =>
      this.sealed.clear(cookies, name),
    );
  }

  private writeOverlay(
    cookies: CookieStore,
    type: OverlayCookieType,
    sid: string,
    writes: SealedCookieWrites,
    revision: number,
    issuedAt: number,
    fromRevision?: number,
    refreshToken?: string,
  ) {
    const binding = this.overlayBinding(type, sid);
    if (
      isOverlayForgotten(this.config, binding) ||
      (type === 'Refresh' &&
        refreshToken !== undefined &&
        isRefreshLineageInvalidated(this.config, refreshToken))
    ) {
      if (type === 'Refresh') {
        throw new RefreshGrantInvalidatedError();
      }
      return;
    }

    const write = writes[0];
    if (
      !write?.[1] ||
      writes.some(([name, value]) => value && name !== write[0])
    ) {
      throw new Error('Session updates must fit in one cookie.');
    }
    const [name, seal] = write;
    this.assertOverlayCombinedBudget(cookies, writes, name);
    // A delayed response cannot safely delete a slot that may have since
    // been reused. Only a full login or logout clears fixed slots.
    this.write(cookies, writes);
    rememberOverlay(
      this.config,
      binding,
      {
        name,
        seal,
        revision,
        expiresAt: issuedAt + this.config.session.absoluteDuration,
      },
      fromRevision,
    );
  }

  private wrap<T>(
    part: CookieType,
    sid: string,
    data: T,
  ): SealedPartEnvelope<T> {
    return {
      v: 1,
      sid,
      part,
      iss: this.config.issuerBaseURL,
      cid: this.config.clientId,
      data,
    };
  }

  private isValidEnvelope<T>(
    envelope: SealedPartEnvelope<T> | undefined,
    expectedPart: CookieType,
    expectedSid?: string,
  ): envelope is SealedPartEnvelope<T> {
    if (!envelope || typeof envelope !== 'object') {
      return false;
    }

    if (
      envelope.v !== 1 ||
      envelope.part !== expectedPart ||
      envelope.iss !== this.config.issuerBaseURL ||
      envelope.cid !== this.config.clientId ||
      typeof envelope.sid !== 'string' ||
      envelope.sid.length === 0
    ) {
      return false;
    }

    if (expectedSid !== undefined && envelope.sid !== expectedSid) {
      return false;
    }

    return true;
  }

  private assertBaseSessionBudget(
    cookies: CookieStore,
    baseWrites: SealedCookieWrites,
  ): void {
    const sessionBytes = cookieHeaderBytes(baseWrites);
    if (sessionBytes > SESSION_COOKIE_HEADER_LIMIT_BYTES) {
      throw new Error(
        `The session's cookies need ${sessionBytes} bytes of a request's Cookie header, more than ${SESSION_COOKIE_HEADER_LIMIT_BYTES}.`,
      );
    }

    const remainingTransactions = this.getRemainingTransactionCookies(cookies);
    if (remainingTransactions.length === 0) {
      return;
    }

    const sessionPairs = baseWrites
      .filter(([, value]) => value !== '')
      .map(([name, value]) => ({ name, value }));
    const combinedBytes = cookiePairsHeaderBytes([
      ...sessionPairs,
      ...remainingTransactions,
    ]);
    if (combinedBytes > AUTH_COOKIE_HEADER_LIMIT_BYTES) {
      throw new Error(
        `The session's cookies combined with pending login cookies need ${combinedBytes} bytes of a request's Cookie header, more than ${AUTH_COOKIE_HEADER_LIMIT_BYTES}.`,
      );
    }
  }

  private assertOverlayCombinedBudget(
    cookies: CookieStore,
    overlayWrites: SealedCookieWrites,
    replacedName: string,
  ): void {
    const allPairs: Array<{ name: string; value: string }> = overlayWrites
      .filter(([, value]) => value !== '')
      .map(([name, value]) => ({ name, value }));

    allPairs.push(...this.otherAuthCookiePairs(cookies, replacedName));

    const combinedBytes = cookiePairsHeaderBytes(allPairs);
    if (combinedBytes > AUTH_COOKIE_HEADER_LIMIT_BYTES) {
      throw new Error(
        `The session's cookies combined with pending login cookies need ${combinedBytes} bytes of a request's Cookie header, more than ${AUTH_COOKIE_HEADER_LIMIT_BYTES}.`,
      );
    }
  }

  private otherAuthCookiePairs(
    cookies: CookieStore,
    replacedName: string,
  ): Array<{ name: string; value: string }> {
    const pairs: Array<{ name: string; value: string }> = sessionOverlays(
      cookies,
      this.cookieName,
    ).filter(({ name }) => name !== replacedName);
    for (const type of BASE_COOKIE_TYPES) {
      const base = this.name(type);
      const whole = cookies.get(base)?.value;
      if (whole) {
        pairs.push({ name: base, value: whole });
        continue;
      }
      for (let i = 0; i < MAX_PIECES; i++) {
        const chunkName = `${base}.${i}`;
        const chunkValue = cookies.get(chunkName)?.value;
        if (chunkValue) {
          pairs.push({ name: chunkName, value: chunkValue });
        }
      }
    }

    pairs.push(...this.getRemainingTransactionCookies(cookies));
    return pairs;
  }

  private getRemainingTransactionCookies(
    cookies: CookieStore,
  ): Array<{ name: string; value: string }> {
    const txName = this.config.transaction.name;
    const names = [
      ...Array.from(
        { length: MAX_CONCURRENT_TRANSACTIONS },
        (_, index) => `${txName}.${index}`,
      ),
      txName,
    ];
    const pairs: Array<{ name: string; value: string }> = [];
    for (const name of names) {
      const value = cookies.get(name)?.value;
      if (value) {
        pairs.push({ name, value });
      }
    }
    return pairs;
  }

  private name(type: CookieType): string {
    return `${this.cookieName}.${type}`;
  }

  private write(cookies: CookieStore, writes: SealedCookieWrites): void {
    for (const [name, value, options] of writes) {
      cookies.set(name, value, options);
    }
  }
}
