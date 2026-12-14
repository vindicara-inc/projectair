import { describe, expect, it } from 'vitest';
import {
  INTENT_MAX_AGE_MS,
  safeReturnPath,
  saveApprovalIntent,
  storeApprovalResult,
  takeApprovalIntent,
  takeApprovalResult,
  type ApprovalIntent,
  type IntentStorage
} from './approval-intent';

class MemoryStorage implements IntentStorage {
  private readonly items = new Map<string, string>();
  get length(): number { return this.items.size; }
  key(i: number): string | null { return [...this.items.keys()][i] ?? null; }
  getItem(k: string): string | null { return this.items.get(k) ?? null; }
  setItem(k: string, v: string): void { this.items.set(k, v); }
  removeItem(k: string): void { this.items.delete(k); }
  keys(): string[] { return [...this.items.keys()]; }
}

const NOW = 1_800_000_000_000;

function intent(overrides: Partial<ApprovalIntent> = {}): ApprovalIntent {
  return {
    run_id: 'run_1',
    challenge_id: 'ch_1',
    decision: 'approve',
    approved_content_hash: 'c'.repeat(64),
    return_path: '/flightdeck/runs/run_1',
    verifier: 'verifier-1',
    created_at: NOW,
    ...overrides
  };
}

describe('approval intent store', () => {
  it('round-trips the intent under its OAuth state', () => {
    const storage = new MemoryStorage();
    saveApprovalIntent('state-a', intent(), storage);
    expect(takeApprovalIntent('state-a', storage, NOW + 1000)).toEqual(intent());
  });

  it('returns nothing for a state that does not match', () => {
    const storage = new MemoryStorage();
    saveApprovalIntent('state-a', intent(), storage);
    expect(takeApprovalIntent('state-b', storage, NOW)).toBeNull();
    expect(takeApprovalIntent(null, storage, NOW)).toBeNull();
    expect(takeApprovalIntent('state-a', storage, NOW)).not.toBeNull();
  });

  it('clears the intent after use so a replayed callback relays nothing', () => {
    const storage = new MemoryStorage();
    saveApprovalIntent('state-a', intent(), storage);
    expect(takeApprovalIntent('state-a', storage, NOW)).not.toBeNull();
    expect(takeApprovalIntent('state-a', storage, NOW)).toBeNull();
    expect(storage.length).toBe(0);
  });

  it('keeps the normal sign-in verifier untouched', () => {
    const storage = new MemoryStorage();
    storage.setItem('air_flightdeck_pkce', 'login-verifier');
    saveApprovalIntent('state-a', intent(), storage);
    takeApprovalIntent('state-a', storage, NOW);
    expect(storage.getItem('air_flightdeck_pkce')).toBe('login-verifier');
  });

  it('refuses an expired intent and prunes stale ones on save', () => {
    const storage = new MemoryStorage();
    saveApprovalIntent('old', intent({ created_at: NOW }), storage);
    expect(takeApprovalIntent('old', storage, NOW + INTENT_MAX_AGE_MS + 1)).toBeNull();
    saveApprovalIntent('old2', intent({ created_at: NOW }), storage);
    saveApprovalIntent('new', intent({ created_at: NOW + INTENT_MAX_AGE_MS + 1 }), storage);
    expect(storage.keys()).toEqual(['air_flightdeck_approval_intent:new']);
  });

  it('rejects a malformed stored intent', () => {
    const storage = new MemoryStorage();
    storage.setItem('air_flightdeck_approval_intent:bad', JSON.stringify({ run_id: 'r', decision: 'maybe' }));
    expect(takeApprovalIntent('bad', storage, NOW)).toBeNull();
  });

  it('only returns to Flightdeck paths', () => {
    expect(safeReturnPath('/flightdeck/runs/run_1')).toBe('/flightdeck/runs/run_1');
    expect(safeReturnPath('https://evil.example/')).toBe('/flightdeck/runs');
    expect(safeReturnPath('//evil.example/flightdeck/')).toBe('/flightdeck/runs');
  });

  it('hands the outcome to the run page exactly once', () => {
    const storage = new MemoryStorage();
    storeApprovalResult({ ok: false, message: 'needs a fresh sign-in' }, storage);
    expect(takeApprovalResult(storage)).toEqual({ ok: false, message: 'needs a fresh sign-in' });
    expect(takeApprovalResult(storage)).toBeNull();
  });
});
