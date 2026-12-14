// What a person needs in front of them before deciding on a halted action:
// the steps that led to it and the findings raised so far.
import type { ChallengeView, CloudFinding, TimelineEntry } from '$lib/console/api/cloud-types';

export const STEPS_BEFORE = 5;

// The last few timeline entries before the halted step. The entry is found by
// step_id; if the timeline does not carry it, the step index bounds the slice.
export function stepsBefore(entries: TimelineEntry[], challenge: ChallengeView, limit = STEPS_BEFORE): TimelineEntry[] {
  const at = entries.findIndex((e) => e.step_id === challenge.step_id);
  const before = at >= 0 ? entries.slice(0, at) : entries.filter((e) => e.ordinal < challenge.step_index);
  return before.slice(-limit);
}

export function findingsSoFar(findings: CloudFinding[], challenge: ChallengeView): CloudFinding[] {
  return findings.filter((f) => f.step_index <= challenge.step_index);
}

export function prettyArgs(args: Record<string, unknown>): string {
  return Object.keys(args).length ? JSON.stringify(args, null, 2) : '(no arguments)';
}

export function canDecide(role: string | null | undefined): boolean {
  return role === 'owner' || role === 'admin' || role === 'member';
}
