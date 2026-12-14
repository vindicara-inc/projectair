import { describe, expect, it } from 'vitest';
import type { ChallengeView, CloudFinding, TimelineEntry } from '$lib/console/api/cloud-types';
import { canDecide, findingsSoFar, prettyArgs, stepsBefore } from './challenge-context';

function entry(ordinal: number): TimelineEntry {
  return {
    ordinal,
    step_id: `s${ordinal}`,
    timestamp: '2026-10-19T12:00:00Z',
    kind: 'tool_start',
    summary: `step ${ordinal}`,
    authority: { kind: 'agent-key', subject: null, issuer: null, detail: '' },
    evidence: 'signed',
    evidence_detail: '',
    findings: [],
    target: false,
    in_ancestry: false
  };
}

const challenge: ChallengeView = {
  challenge_id: 'ch',
  step_id: 's7',
  step_index: 7,
  tool_name: 'shell',
  tool_args: { cmd: 'cat ~/.ssh/id_rsa' },
  blocked_reason: 'step-up rule',
  content_hash: 'h'.repeat(64),
  status: 'pending',
  decision: null,
  decided_by: null,
  decided_at: null
};

function finding(step_index: number): CloudFinding {
  return { detector_id: 'ASI02', title: 't', severity: 'high', step_id: `s${step_index}`, step_index, description: '' };
}

describe('challenge context', () => {
  const entries = Array.from({ length: 10 }, (_, i) => entry(i));

  it('shows the last five steps before the halted one', () => {
    expect(stepsBefore(entries, challenge).map((e) => e.ordinal)).toEqual([2, 3, 4, 5, 6]);
  });

  it('falls back to the step index when the timeline lacks the step id', () => {
    expect(stepsBefore(entries, { ...challenge, step_id: 'missing', step_index: 3 }).map((e) => e.ordinal)).toEqual([0, 1, 2]);
  });

  it('keeps findings up to and including the halted step', () => {
    expect(findingsSoFar([finding(2), finding(7), finding(9)], challenge).map((f) => f.step_index)).toEqual([2, 7]);
  });

  it('pretty-prints arguments and says so when there are none', () => {
    expect(prettyArgs(challenge.tool_args)).toBe('{\n  "cmd": "cat ~/.ssh/id_rsa"\n}');
    expect(prettyArgs({})).toBe('(no arguments)');
  });

  it('lets owners, admins, and members decide, never viewers', () => {
    expect(['owner', 'admin', 'member'].every(canDecide)).toBe(true);
    expect(canDecide('viewer')).toBe(false);
    expect(canDecide(undefined)).toBe(false);
  });
});
