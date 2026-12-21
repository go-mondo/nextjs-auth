import type { Config } from '../../config/types';
import { MAX_KEYS_PER_LINEAGE } from '../../oauth/refresh-grant-queue';
import type { Session } from '../model';
import { epoch } from '../utils';

// Fixed-width sentinel outside the base64url alphabet of overlay bindings.
export const NO_PREVIOUS_LOGIN = '............';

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
// its last sealed value. Never retain plaintext credentials or base sessions.
type Backup = {
  name: string;
  seal: string;
  revision: number;
  /** Each range identifies one batch that can still overwrite both slots. */
  overlaps?: Array<{ after: number; through: number }>;
  expiresAt: number;
};
const backups = new WeakMap<Config, Map<string, Backup>>();
const MAX_BACKUPS = 2000;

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
  if (fromRevision !== undefined) {
    // A newer burst can finish before the first burst's responses arrive.
    // Keep distinct ranges so sequential grants between them are not evidence
    // of overlap. At most one new range is added per revision.
    const overlaps =
      previous?.revision === entry.revision - 1
        ? (previous.overlaps?.filter(
            ({ after, through }) =>
              entry.revision - through < MAX_KEYS_PER_LINEAGE &&
              after !== fromRevision,
          ) ?? [])
        : [];
    if (entry.revision > fromRevision + 1) {
      overlaps.push({ after: fromRevision, through: entry.revision });
    }
    if (overlaps.length) entry.overlaps = overlaps;
  }
  entries.delete(binding);
  entries.set(binding, entry);
  if (entries.size > MAX_BACKUPS) {
    const oldest = entries.keys().next().value;
    if (oldest !== undefined) entries.delete(oldest);
  }
}

export function forgetOverlay(config: Config, binding: string) {
  backups.get(config)?.delete(binding);
}
