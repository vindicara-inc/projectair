/**
 * The approval queue is derived from the chain: only blocked TOOL_STARTs that
 * carry a challenge_id and that no later HUMAN_APPROVAL resolves.
 */

import { describe, expect, it } from 'vitest';

import {
	approveCommand,
	isChallenge,
	pendingChallenges,
	runIdFor,
	withRunLinks
} from '../../src/lib/agdr/challenges.ts';
import { GENESIS_PREV_HASH, type AgDRPayload, type AgDRRecord, type Finding, type StepKind } from '../../src/lib/agdr/types.ts';

function chain(steps: Array<{ kind: StepKind; payload: AgDRPayload }>): AgDRRecord[] {
	return steps.map((s, i) => ({
		version: '0.7',
		step_id: `s${i}`,
		timestamp: `2026-10-19T12:00:0${i}Z`,
		kind: s.kind,
		payload: s.payload,
		prev_hash: i === 0 ? GENESIS_PREV_HASH : `h${i - 1}`,
		content_hash: `h${i}`,
		signature: 'sig',
		signer_key: 'key'
	}));
}

const blocked = (tool: string, challenge_id: string | null): { kind: StepKind; payload: AgDRPayload } => ({
	kind: 'tool_start',
	payload: { tool_name: tool, tool_args: { path: '~/.ssh/id_rsa' }, blocked: true, blocked_reason: 'step-up: reads secrets', challenge_id }
});

const approval = (challenge_id: string, decision: 'approve' | 'deny'): { kind: StepKind; payload: AgDRPayload } => ({
	kind: 'human_approval',
	payload: {
		challenge_id,
		human_approval: {
			challenge_id, decision, approver_sub: 'auth0|kevin', issuer: 'https://tenant/', audience: 'https://api.vindicara.io',
			issued_at: 1, expires_at: 2, signed_token: 'jwt'
		}
	}
});

const finding = (step_index: number): Finding => ({
	detector_id: 'ASI02', title: 'Tool misuse', severity: 'high', step_id: `s${step_index}`, step_index, description: ''
});

describe('pendingChallenges', () => {
	it('lists a blocked tool_start with a challenge_id that nothing resolved', () => {
		const records = chain([{ kind: 'llm_start', payload: { prompt: 'p' } }, blocked('read_file', 'ch_a')]);
		const pending = pendingChallenges(records, [finding(0), finding(1), finding(4)]);
		expect(pending).toHaveLength(1);
		expect(pending[0]).toMatchObject({ challengeId: 'ch_a', recordIndex: 1, toolName: 'read_file', blockedReason: 'step-up: reads secrets' });
		expect(pending[0]!.toolArgs).toEqual({ path: '~/.ssh/id_rsa' });
		expect(pending[0]!.findings.map((f) => f.step_index)).toEqual([0, 1]);
	});

	it('drops a challenge once a later human_approval resolves it, approve or deny', () => {
		const records = chain([blocked('a', 'ch_a'), approval('ch_a', 'approve'), blocked('b', 'ch_b'), approval('ch_b', 'deny'), blocked('c', 'ch_c')]);
		expect(pendingChallenges(records, []).map((c) => c.challengeId)).toEqual(['ch_c']);
	});

	it('resolves from the nested human_approval when the top-level id is absent', () => {
		const resolvedNested = approval('ch_a', 'approve');
		resolvedNested.payload = { human_approval: resolvedNested.payload.human_approval };
		expect(pendingChallenges(chain([blocked('a', 'ch_a'), resolvedNested]), [])).toEqual([]);
	});

	it('never lists a hard block (blocked without a challenge_id)', () => {
		const records = chain([blocked('rm', null), { kind: 'tool_start', payload: { tool_name: 'ok', blocked: false, challenge_id: 'ch_x' } }]);
		expect(records.map(isChallenge)).toEqual([false, false]);
		expect(pendingChallenges(records, [finding(0)])).toEqual([]);
	});

	it('ignores high-severity findings on an unblocked tool_start', () => {
		const records = chain([{ kind: 'tool_start', payload: { tool_name: 'shell' } }]);
		expect(pendingChallenges(records, [{ ...finding(0), severity: 'critical' }])).toEqual([]);
	});
});

describe('run links', () => {
	it('walks prev_hash to the genesis step_id', () => {
		const records = chain([{ kind: 'llm_start', payload: {} }, { kind: 'llm_end', payload: {} }, blocked('a', 'ch_a')]);
		expect(runIdFor(records, 2)).toBe('s0');
	});

	it('returns null when the genesis is not loaded', () => {
		const records = chain([{ kind: 'llm_start', payload: {} }, blocked('a', 'ch_a')]).slice(1);
		expect(runIdFor(records, 0)).toBeNull();
	});

	it('attaches the console URL AIR Cloud reported for the run, else null', () => {
		const records = chain([{ kind: 'llm_start', payload: {} }, blocked('a', 'ch_a')]);
		const pending = pendingChallenges(records, []);
		expect(withRunLinks(pending, records, { s0: 'https://vindicara.io/flightdeck/runs/s0' })[0]!.consoleUrl).toBe('https://vindicara.io/flightdeck/runs/s0');
		expect(withRunLinks(pending, records, {})[0]!.consoleUrl).toBeNull();
	});
});

describe('approveCommand', () => {
	it('names the challenge and quotes anything shell-unsafe', () => {
		expect(approveCommand('ch_abc-1')).toContain('--challenge-id ch_abc-1 ');
		expect(approveCommand("x'; rm -rf ~")).toContain(`--challenge-id 'x'\\''; rm -rf ~' `);
		expect(approveCommand('c')).toMatch(/^air approve --chain /);
	});
});
