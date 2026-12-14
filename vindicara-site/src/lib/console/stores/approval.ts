// The human-approval step-up. Every Approve / Deny click is its own Auth0
// sign-in (prompt=login, max_age=0), and the access token it yields is relayed
// to AIR Cloud exactly once. AIR Cloud cannot mint that token, so it cannot
// forge an approval; the agent re-verifies it against the IdP and signs the
// HUMAN_APPROVAL with its own chain key.
import { env } from '$env/dynamic/public';
import { approvalErrorMessage } from '$lib/console/api/cloud';
import type { ApprovalDecision, ApprovalReceipt, ChallengeView } from '$lib/console/api/cloud-types';
import { buildAuthorizeUrl } from '$lib/console/auth/authorize';
import { challengeFromVerifier, randomVerifier } from '$lib/console/auth/pkce';
import {
  safeReturnPath,
  saveApprovalIntent,
  storeApprovalResult,
  type ApprovalIntent
} from '$lib/console/auth/approval-intent';
import { cloud } from '$lib/console/stores/cloud';
import { exchangeAuthCode } from '$lib/console/stores/session';

export async function beginApprovalStepUp(runId: string, challenge: ChallengeView, decision: ApprovalDecision): Promise<void> {
  const domain = env.PUBLIC_AUTH0_DOMAIN;
  const clientId = env.PUBLIC_AUTH0_CLIENT_ID;
  if (!domain || !clientId) {
    throw new Error('Auth0 is not configured. Set PUBLIC_AUTH0_DOMAIN and PUBLIC_AUTH0_CLIENT_ID.');
  }
  const verifier = randomVerifier();
  const state = randomVerifier();
  saveApprovalIntent(state, {
    run_id: runId,
    challenge_id: challenge.challenge_id,
    decision,
    approved_content_hash: challenge.content_hash,
    return_path: `${location.pathname}${location.search}`,
    verifier,
    created_at: Date.now()
  });
  const codeChallenge = await challengeFromVerifier(verifier);
  const url = buildAuthorizeUrl({
    domain,
    clientId,
    origin: location.origin,
    codeChallenge,
    audience: env.PUBLIC_AUTH0_AUDIENCE,
    state,
    stepUp: true
  });
  location.assign(url.toString());
}

function receiptMessage(r: ApprovalReceipt): string {
  const who = r.approver_email ?? r.approver_sub;
  const verb = r.decision === 'approve' ? 'Approved' : 'Denied';
  return `${verb} as ${who}. The agent records the decision on its own chain when it next checks in.`;
}

// Runs on the auth callback when the returned state matches an approval
// intent. The fresh token is deliberately NOT stored as the console's sign-in
// token: it has just been handed to the relay (AIR Cloud keeps a copy for the
// agent to verify), it exists to authorize this one decision, and if a
// different person completed the step-up, adopting it would quietly swap who
// the console is signed in as. The existing session is left exactly as it was.
export async function completeApprovalStepUp(code: string, intent: ApprovalIntent): Promise<string> {
  const back = safeReturnPath(intent.return_path);
  try {
    const token = await exchangeAuthCode(code, intent.verifier);
    const receipt = await cloud.submitApproval(intent.run_id, {
      challenge_id: intent.challenge_id,
      decision: intent.decision,
      approved_content_hash: intent.approved_content_hash,
      token
    });
    storeApprovalResult({ ok: true, message: receiptMessage(receipt) });
  } catch (e) {
    storeApprovalResult({ ok: false, message: approvalErrorMessage(e) });
  }
  return back;
}

// The person backed out of (or failed) the step-up on the Auth0 page.
export function abandonApprovalStepUp(intent: ApprovalIntent, reason: string): string {
  storeApprovalResult({ ok: false, message: `No decision was sent. The sign-in did not complete: ${reason}` });
  return safeReturnPath(intent.return_path);
}
