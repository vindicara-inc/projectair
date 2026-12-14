/**
 * Halted actions waiting on a human, derived from the chain itself.
 *
 * A challenge is a TOOL_START with `blocked: true` and a non-null
 * `challenge_id`. It is resolved once a later HUMAN_APPROVAL carries the same
 * `challenge_id`. A blocked TOOL_START without a challenge_id is a hard BLOCK
 * and is never approvable, so it never appears here.
 *
 * The dashboard only shows these. Deciding one takes a fresh IdP sign-in that
 * the agent verifies and signs into its own chain (Flightdeck or
 * `air approve`); a click in this browser would not be an approval.
 */

import { GENESIS_PREV_HASH, type AgDRRecord, type Finding } from './types.ts';

export interface PendingChallenge {
	challengeId: string;
	record: AgDRRecord;
	recordIndex: number;
	toolName: string | null;
	toolArgs: Record<string, unknown>;
	blockedReason: string | null;
	/** Findings raised at or before the halted step. */
	findings: Finding[];
}

export function isChallenge(record: AgDRRecord): boolean {
	return record.kind === 'tool_start' && record.payload.blocked === true && typeof record.payload.challenge_id === 'string' && record.payload.challenge_id !== '';
}

function resolvedIds(records: AgDRRecord[]): Set<string> {
	const ids = new Set<string>();
	for (const r of records) {
		const id = r.kind === 'human_approval' ? (r.payload.challenge_id ?? r.payload.human_approval?.challenge_id) : null;
		if (typeof id === 'string' && id) ids.add(id);
	}
	return ids;
}

export function pendingChallenges(records: AgDRRecord[], findings: Finding[]): PendingChallenge[] {
	const resolved = resolvedIds(records);
	const out: PendingChallenge[] = [];
	records.forEach((record, recordIndex) => {
		if (!isChallenge(record)) return;
		const challengeId = record.payload.challenge_id as string;
		if (resolved.has(challengeId)) return;
		out.push({
			challengeId,
			record,
			recordIndex,
			toolName: record.payload.tool_name ?? null,
			toolArgs: record.payload.tool_args ?? {},
			blockedReason: record.payload.blocked_reason ?? null,
			findings: findings.filter((f) => f.step_index <= recordIndex)
		});
	});
	return out;
}

/**
 * The AIR Cloud run a record belongs to: the step_id of its chain's genesis,
 * found by walking prev_hash back through the loaded records. Null when the
 * genesis is not loaded, in which case no run link is offered.
 */
export function runIdFor(records: AgDRRecord[], recordIndex: number): string | null {
	const byHash = new Map(records.map((r) => [r.content_hash, r]));
	let current = records[recordIndex];
	const seen = new Set<string>();
	while (current && !seen.has(current.step_id)) {
		if (current.prev_hash === GENESIS_PREV_HASH) return current.step_id;
		seen.add(current.step_id);
		current = byHash.get(current.prev_hash);
	}
	return null;
}

export interface QueuedChallenge extends PendingChallenge {
	/** The run's Flightdeck page, when AIR Cloud reported one. */
	consoleUrl: string | null;
}

export function withRunLinks(challenges: PendingChallenge[], records: AgDRRecord[], runConsoleUrls: Record<string, string>): QueuedChallenge[] {
	return challenges.map((c) => {
		const runId = runIdFor(records, c.recordIndex);
		return { ...c, consoleUrl: runId ? (runConsoleUrls[runId] ?? null) : null };
	});
}

/** The operator path when Flightdeck is not in reach. */
export function approveCommand(challengeId: string): string {
	const id = /^[A-Za-z0-9_.:-]+$/.test(challengeId) ? challengeId : `'${challengeId.replace(/'/g, `'\\''`)}'`;
	return `air approve --chain "$AIR_CHAIN" --challenge-id ${id} --tenant "$AUTH0_DOMAIN" --audience "$AUTH0_AUDIENCE" --client-id "$AUTH0_CLIENT_ID" --device`;
}
