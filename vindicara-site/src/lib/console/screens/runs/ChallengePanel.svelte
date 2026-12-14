<script lang="ts">
  // One halted action. Pending: everything needed to decide, then Approve /
  // Deny, each of which is its own fresh Auth0 sign-in. Relayed: the decision
  // is with AIR Cloud and the agent has yet to sign it onto its chain.
  // Approved / denied: the chain itself carries the signed decision.
  import type { ApprovalDecision, ChallengeView, CloudFinding, TimelineEntry } from '$lib/console/api/cloud-types';
  import { beginApprovalStepUp } from '$lib/console/stores/approval';
  import ChallengeContext from './ChallengeContext.svelte';
  import { prettyArgs } from './challenge-context';

  let {
    runId,
    challenge,
    steps,
    findings,
    canDecide
  }: { runId: string; challenge: ChallengeView; steps: TimelineEntry[]; findings: CloudFinding[]; canDecide: boolean } = $props();

  let starting = $state<ApprovalDecision | null>(null);
  let error = $state<string | null>(null);

  let tool = $derived(challenge.tool_name ?? 'unnamed tool');
  let who = $derived(challenge.decided_by ?? 'an unidentified approver');
  let when = $derived(challenge.decided_at ? ` at ${challenge.decided_at}` : '');

  async function decide(decision: ApprovalDecision) {
    error = null;
    starting = decision;
    try {
      await beginApprovalStepUp(runId, challenge, decision);
    } catch (e) {
      error = e instanceof Error ? e.message : 'Could not start the sign-in for this decision.';
      starting = null;
    }
  }
</script>

{#if challenge.status === 'pending'}
  <section class="cp glass hud pending">
    <div class="top">
      <div>
        <div class="lab">Waiting for a human</div>
        <h3><span class="mono">{tool}</span> is halted until someone decides</h3>
      </div>
      {#if canDecide}
        <div class="btns">
          <button class="btn ok" type="button" disabled={starting !== null} onclick={() => decide('approve')}>{starting === 'approve' ? 'Opening sign-in...' : 'Approve'}</button>
          <button class="btn crit" type="button" disabled={starting !== null} onclick={() => decide('deny')}>{starting === 'deny' ? 'Opening sign-in...' : 'Deny'}</button>
        </div>
      {:else}
        <span class="note">Your role is viewer, so you can see this but not decide it.</span>
      {/if}
    </div>
    <div class="why"><b>Why it halted:</b> {challenge.blocked_reason ?? 'The containment policy requires a human for this action.'}</div>
    <div class="field">
      <div class="lab">Arguments</div>
      <pre>{prettyArgs(challenge.tool_args)}</pre>
    </div>
    <ChallengeContext {steps} {findings} />
    {#if canDecide}
      <p class="fine">Each decision asks you to sign in again. The agent checks that sign-in with Auth0 itself and signs the decision onto its own chain; AIR Cloud only passes it along.</p>
    {/if}
    {#if error}<div class="err">{error}</div>{/if}
    <div class="ids mono">challenge {challenge.challenge_id} · step {challenge.step_index}</div>
  </section>
{:else if challenge.status === 'relayed'}
  <section class="cp glass hud relayed">
    <div class="lab">Decision sent</div>
    <p><b>{challenge.decision === 'deny' ? 'Denied' : 'Approved'} by {who}{when}</b>, waiting for the agent to record it on its chain. <span class="mono">{tool}</span> stays halted until then.</p>
    <div class="ids mono">challenge {challenge.challenge_id} · step {challenge.step_index}</div>
  </section>
{:else}
  <section class="cp glass hud {challenge.status}">
    <div class="lab">{challenge.status === 'approved' ? 'Approved on chain' : 'Denied on chain'}</div>
    <p><b>{challenge.status === 'approved' ? 'Approved' : 'Denied'} by {who}{when}.</b> <span class="mono">{tool}</span> {challenge.status === 'approved' ? 'resumed under that signed approval.' : 'never ran.'}</p>
    <div class="ids mono">challenge {challenge.challenge_id} · step {challenge.step_index}</div>
  </section>
{/if}

<style>
  .cp { padding: 18px 20px; display: flex; flex-direction: column; gap: 12px; border-left: 3px solid var(--stroke); }
  .pending { border-left-color: var(--air); }
  .relayed { border-left-color: #ffb454; }
  .approved { border-left-color: #48e6a4; }
  .denied { border-left-color: var(--air); }
  .top { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; }
  .lab { font-family: var(--mono); font-size: 10px; letter-spacing: .16em; text-transform: uppercase; color: var(--ink); font-weight: 600; }
  h3 { margin: 6px 0 0; font-family: var(--display); font-size: 16px; font-weight: 600; color: var(--ink); }
  .btns { display: flex; gap: 8px; }
  .btns .btn { font-size: 12px; padding: 8px 16px; }
  .btn:disabled { cursor: wait; }
  .note { font-size: 12px; color: var(--ink); font-weight: 600; }
  .why, p { margin: 0; font-size: 13px; line-height: 1.5; color: var(--ink); }
  .fine { font-size: 11px; }
  .field { display: flex; flex-direction: column; gap: 4px; }
  pre { margin: 0; padding: 10px 12px; border: 1px solid var(--stroke); background: rgba(0,0,0,.35); font-family: var(--mono); font-size: 12px; line-height: 1.5; color: var(--ink); white-space: pre-wrap; word-break: break-word; max-height: 260px; overflow: auto; }
  .err { padding: 10px 14px; border: 1px solid rgba(230,57,70,.5); background: rgba(230,57,70,.12); color: var(--ink); font-size: 12px; }
  .mono { font-family: var(--mono); font-size: 11px; color: var(--ink); }
  .ids { font-size: 10px; word-break: break-all; }
</style>
