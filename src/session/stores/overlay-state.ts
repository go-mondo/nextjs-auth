import { createHash } from 'node:crypto';
import type { Config } from '../../config/types';
import { MAX_KEYS_PER_LINEAGE } from '../../oauth/refresh-grant-queue';
import type { Session } from '../model';
import { epoch } from '../utils';

// Fixed-width sentinel outside the base64url alphabet of overlay bindings.
export const NO_PREVIOUS_LOGIN = '............';

export function computeLoginTag(config: Config, sid: string): string {
  return createHash('sha256')
    .update(
      JSON.stringify([config.issuerBaseURL, config.clientId, 'Login', sid]),
    )
    .digest('base64url')
    .slice(0, NO_PREVIOUS_LOGIN.length);
}

export function computeOverlayBinding(
  config: Config,
  type: 'Touch' | 'Refresh',
  sid: string,
): string {
  const tag = computeLoginTag(config, sid);
  const typeHash = createHash('sha256')
    .update(JSON.stringify([config.issuerBaseURL, config.clientId, type, sid]))
    .digest('base64url')
    .slice(0, 43 - NO_PREVIOUS_LOGIN.length);
  return `${tag}${typeHash}`;
}

/** Short concurrency/reordering grace window (seconds) for overlay backups and logout tombstones. */
export const OVERLAY_BACKUP_GRACE_SECONDS = 30;

/** Maximum lifetime (seconds) for a form_post login-time tag->predecessor link. */
const TAG_PREDECESSOR_TTL_SECONDS = 3600;

/** Maximum number of chained predecessor bindings retained per active login. */
const MAX_PREDECESSORS_PER_LOGIN = 8;

// Keep cookie bookkeeping off the public session and its JSON representation.
type OverlayState = {
  slot: number;
  refreshSlot: number;
  /** Fallback captured before the browser left for a cross-site callback. */
  loginSlots?: number;
  previousTag?: string;
  revision: number;
  /** Browser snapshot before a worker recovered a newer rotation. */
  visibleRevision?: number;
  grantRevision?: number;
  rotationOnly?: boolean;
};
const states = new WeakMap<Session, OverlayState>();

export function overlayState(session: Session): OverlayState {
  let state = states.get(session);
  if (!state) {
    state = { slot: 0, refreshSlot: 0, revision: 0 };
    states.set(session, state);
  }
  return state;
}

// Two slots survive a pair of reordered responses across workers. If more
// responses wrap around and overwrite a slot, the writing worker can recover
// its last sealed value for a short concurrency grace window. Never retain
// plaintext credentials or base sessions.
type Backup = {
  name: string;
  seal: string;
  revision: number;
  /** Each range identifies one batch that can still overwrite both slots. */
  overlaps?: Array<{ after: number; through: number }>;
  expiresAt: number;
};

type PredecessorRecord = {
  bindings: Set<string>;
  expiresAt: number;
};

type TagPredecessorRecord = {
  touch: Set<string>;
  refresh: Set<string>;
  expiresAt: number;
};

const backups = new WeakMap<Config, Map<string, Backup>>();
const predecessors = new WeakMap<Config, Map<string, PredecessorRecord>>();
const tagPredecessors = new WeakMap<
  Config,
  Map<string, TagPredecessorRecord>
>();
const tombstones = new WeakMap<Config, Map<string, number>>();
const MAX_BACKUPS = 2000;

function trimMap<K, V>(map: Map<K, V>) {
  while (map.size > MAX_BACKUPS) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

export function getBackup(config: Config, binding: string) {
  const entries = backups.get(config);
  const entry = entries?.get(binding);
  if (entry && entry.expiresAt <= epoch()) {
    entries?.delete(binding);
    return undefined;
  }
  return entry;
}

export function rememberOverlay(
  config: Config,
  binding: string,
  entry: Backup,
  fromRevision?: number,
) {
  let entries = backups.get(config);
  if (!entries) {
    entries = new Map();
    backups.set(config, entries);
  }
  const previous = entries.get(binding);
  if (previous && previous.revision > entry.revision) return;
  const boundedEntry: Backup = {
    ...entry,
    expiresAt: Math.min(
      entry.expiresAt,
      epoch() + OVERLAY_BACKUP_GRACE_SECONDS,
    ),
  };
  if (fromRevision !== undefined) {
    // A newer burst can finish before the first burst's responses arrive.
    // Keep distinct ranges so sequential grants between them are not evidence
    // of overlap. At most one new range is added per revision.
    const overlaps =
      previous?.revision === boundedEntry.revision - 1
        ? (previous.overlaps?.filter(
            ({ after, through }) =>
              boundedEntry.revision - through < MAX_KEYS_PER_LINEAGE &&
              after !== fromRevision,
          ) ?? [])
        : [];
    if (boundedEntry.revision > fromRevision + 1) {
      overlaps.push({ after: fromRevision, through: boundedEntry.revision });
    }
    if (overlaps.length) boundedEntry.overlaps = overlaps;
  }
  entries.delete(binding);
  entries.set(binding, boundedEntry);
  trimMap(entries);
}

export function rememberPredecessor(
  config: Config,
  binding: string,
  previousBinding: string,
) {
  if (!previousBinding || previousBinding === binding) return;
  const now = epoch();
  let map = predecessors.get(config);
  if (!map) {
    map = new Map();
    predecessors.set(config, map);
  }
  const existing = map.get(binding);
  const next = new Set<string>(
    existing && existing.expiresAt > now ? existing.bindings : [],
  );
  next.add(previousBinding);
  const prior = map.get(previousBinding);
  if (prior && prior.expiresAt > now) {
    for (const ancestor of prior.bindings) {
      if (next.size >= MAX_PREDECESSORS_PER_LOGIN) break;
      if (ancestor !== binding) next.add(ancestor);
    }
  }
  while (next.size > MAX_PREDECESSORS_PER_LOGIN) {
    const oldest = next.values().next().value;
    if (oldest === undefined) break;
    next.delete(oldest);
  }
  map.delete(binding);
  map.set(binding, {
    bindings: next,
    expiresAt: now + OVERLAY_BACKUP_GRACE_SECONDS,
  });
  trimMap(map);
}

export function rememberTagPredecessor(
  config: Config,
  tag: string,
  touchBinding: string,
  refreshBinding: string,
) {
  if (!tag || tag === NO_PREVIOUS_LOGIN) return;
  const now = epoch();
  let map = tagPredecessors.get(config);
  if (!map) {
    map = new Map();
    tagPredecessors.set(config, map);
  }
  const touchSet = new Set<string>([touchBinding]);
  const refreshSet = new Set<string>([refreshBinding]);
  const predMap = predecessors.get(config);
  const priorTouch = predMap?.get(touchBinding);
  if (priorTouch && priorTouch.expiresAt > now) {
    for (const b of priorTouch.bindings) {
      if (touchSet.size >= MAX_PREDECESSORS_PER_LOGIN) break;
      touchSet.add(b);
    }
  }
  const priorRefresh = predMap?.get(refreshBinding);
  if (priorRefresh && priorRefresh.expiresAt > now) {
    for (const b of priorRefresh.bindings) {
      if (refreshSet.size >= MAX_PREDECESSORS_PER_LOGIN) break;
      refreshSet.add(b);
    }
  }
  map.delete(tag);
  map.set(tag, {
    touch: touchSet,
    refresh: refreshSet,
    expiresAt: now + TAG_PREDECESSOR_TTL_SECONDS,
  });
  trimMap(map);
}

export function linkTagPredecessors(
  config: Config,
  tag: string,
  type: 'Touch' | 'Refresh',
  binding: string,
) {
  if (!tag || tag === NO_PREVIOUS_LOGIN) return;
  const map = tagPredecessors.get(config);
  const record = map?.get(tag);
  if (!record) return;
  if (record.expiresAt <= epoch()) {
    map?.delete(tag);
    return;
  }
  const source = type === 'Touch' ? record.touch : record.refresh;
  for (const prevBinding of source) {
    rememberPredecessor(config, binding, prevBinding);
  }
}

export function isPredecessorBinding(
  config: Config,
  binding: string,
  candidateBinding: string,
  previousTag?: string,
): boolean {
  if (!candidateBinding || candidateBinding === binding) return false;
  if (
    previousTag &&
    previousTag !== NO_PREVIOUS_LOGIN &&
    candidateBinding.startsWith(previousTag)
  ) {
    return true;
  }
  const map = predecessors.get(config);
  const record = map?.get(binding);
  if (!record) return false;
  if (record.expiresAt <= epoch()) {
    map?.delete(binding);
    return false;
  }
  return record.bindings.has(candidateBinding);
}

export function clearOverlayBackup(config: Config, binding: string) {
  backups.get(config)?.delete(binding);
}

export function forgetOverlay(config: Config, binding: string) {
  backups.get(config)?.delete(binding);
  predecessors.get(config)?.delete(binding);
  let map = tombstones.get(config);
  if (!map) {
    map = new Map();
    tombstones.set(config, map);
  }
  map.delete(binding);
  map.set(binding, epoch() + OVERLAY_BACKUP_GRACE_SECONDS);
  trimMap(map);
}

export function isOverlayForgotten(config: Config, binding: string): boolean {
  const map = tombstones.get(config);
  const expiresAt = map?.get(binding);
  if (expiresAt === undefined) return false;
  if (expiresAt <= epoch()) {
    map?.delete(binding);
    return false;
  }
  return true;
}
