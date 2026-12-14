// What an Approve / Deny click needs to survive the step-up redirect to Auth0
// and back. Each intent is stored under its own OAuth state, apart from the
// normal sign-in verifier, so a step-up never disturbs (or is mistaken for) an
// ordinary sign-in. The PKCE verifier for the step-up travels inside the
// intent for the same reason.
import type { ApprovalDecision } from '$lib/console/api/cloud-types';

export interface ApprovalIntent {
  run_id: string;
  challenge_id: string;
  decision: ApprovalDecision;
  approved_content_hash: string;
  return_path: string;
  verifier: string;
  created_at: number;
}

export interface ApprovalResult {
  ok: boolean;
  message: string;
}

export type IntentStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem' | 'key' | 'length'>;

const INTENT_PREFIX = 'air_flightdeck_approval_intent:';
const RESULT_KEY = 'air_flightdeck_approval_result';
// An abandoned step-up (tab closed on the Auth0 page) leaves its intent
// behind; anything older than this is pruned on the next save and refused on
// take. The server separately refuses tokens older than 300 seconds.
export const INTENT_MAX_AGE_MS = 15 * 60 * 1000;

function browserStorage(): IntentStorage | null {
  return typeof sessionStorage === 'undefined' ? null : sessionStorage;
}

function parse(raw: string | null): ApprovalIntent | null {
  if (!raw) return null;
  try {
    const value = JSON.parse(raw) as Partial<ApprovalIntent>;
    const complete =
      typeof value.run_id === 'string' &&
      typeof value.challenge_id === 'string' &&
      (value.decision === 'approve' || value.decision === 'deny') &&
      typeof value.approved_content_hash === 'string' &&
      typeof value.return_path === 'string' &&
      typeof value.verifier === 'string' &&
      typeof value.created_at === 'number';
    return complete ? (value as ApprovalIntent) : null;
  } catch {
    return null;
  }
}

function prune(storage: IntentStorage, now: number): void {
  const stale: string[] = [];
  for (let i = 0; i < storage.length; i += 1) {
    const key = storage.key(i);
    if (!key?.startsWith(INTENT_PREFIX)) continue;
    const intent = parse(storage.getItem(key));
    if (!intent || now - intent.created_at > INTENT_MAX_AGE_MS) stale.push(key);
  }
  for (const key of stale) storage.removeItem(key);
}

// Only same-app paths are honored as a return target, so a tampered intent
// cannot turn the callback into an open redirect.
export function safeReturnPath(path: string): string {
  return path.startsWith('/flightdeck/') && !path.startsWith('//') ? path : '/flightdeck/runs';
}

export function saveApprovalIntent(state: string, intent: ApprovalIntent, storage: IntentStorage | null = browserStorage()): void {
  if (!storage) throw new Error('Session storage is unavailable, so the approval cannot survive the sign-in redirect.');
  prune(storage, intent.created_at);
  storage.setItem(INTENT_PREFIX + state, JSON.stringify(intent));
}

// Returns the intent stored under this state and removes it, so a callback
// URL replayed later finds nothing. A missing, malformed, or expired intent
// returns null and the callback falls through to normal sign-in.
export function takeApprovalIntent(state: string | null, storage: IntentStorage | null = browserStorage(), now: number = Date.now()): ApprovalIntent | null {
  if (!state || !storage) return null;
  const key = INTENT_PREFIX + state;
  const intent = parse(storage.getItem(key));
  storage.removeItem(key);
  if (!intent || now - intent.created_at > INTENT_MAX_AGE_MS) return null;
  return intent;
}

// The outcome shown once on the run page after the callback navigates back.
export function storeApprovalResult(result: ApprovalResult, storage: IntentStorage | null = browserStorage()): void {
  try {
    storage?.setItem(RESULT_KEY, JSON.stringify(result));
  } catch {
    /* storage unavailable: the run page simply shows the refreshed state */
  }
}

export function takeApprovalResult(storage: IntentStorage | null = browserStorage()): ApprovalResult | null {
  if (!storage) return null;
  const raw = storage.getItem(RESULT_KEY);
  storage.removeItem(RESULT_KEY);
  if (!raw) return null;
  try {
    const value = JSON.parse(raw) as Partial<ApprovalResult>;
    return typeof value.ok === 'boolean' && typeof value.message === 'string' ? { ok: value.ok, message: value.message } : null;
  } catch {
    return null;
  }
}
