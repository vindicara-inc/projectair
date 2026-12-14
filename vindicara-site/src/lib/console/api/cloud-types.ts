// Shapes returned by AIR Cloud (src/vindicara/cloud). Kept in one place so the
// Keys and Runs screens and the CLI agree on field names.
import type { AgDRRecord, VerificationResult } from '$lib/console/forensics/types';

export interface CloudWorkspace {
  workspace_id: string;
  name: string;
  owner_email: string;
  created_at: string;
  tier: 'free' | 'pro' | 'team' | 'enterprise' | string;
}

export interface ExchangeResponse {
  session_token: string;
  workspace: CloudWorkspace;
  role: string;
  key_id: string;
  api_key: string | null; // shown once: only on the sign-in that minted it
  created: boolean;
  email: string | null;
  sub: string;
  cloud_url: string;
  console_url: string;
}

export interface RedactedKey {
  key_id: string;
  workspace_id: string;
  role: string;
  name: string | null;
  created_at: string;
  revoked_at: string | null;
}

export interface IssuedKey extends RedactedKey {
  key: string; // the secret, returned exactly once
}

export interface RunSummary {
  run_id: string;
  workspace_id: string;
  api_key_id: string;
  first_at: string;
  last_at: string;
  records: number;
  kinds: Record<string, number>;
  user_intent: string | null;
  signer_key: string;
  verification: 'ok' | 'tampered' | 'broken_chain' | null;
  findings: number | null;
  max_severity: string | null;
  assessed_at: string | null;
  console_url: string;
}

export interface RunsPage {
  workspace_id: string;
  count: number;
  runs: RunSummary[];
}

export interface Authority {
  kind: string;
  subject: string | null;
  issuer: string | null;
  detail: string;
}

export interface TimelineEntry {
  ordinal: number;
  step_id: string;
  timestamp: string;
  kind: string;
  summary: string;
  authority: Authority;
  evidence: 'anchored' | 'signed' | 'gap' | 'unverified';
  evidence_detail: string;
  findings: string[];
  target: boolean;
  in_ancestry: boolean;
}

export interface IncidentTimeline {
  focus: string | null;
  anchors: number;
  entries: TimelineEntry[];
  gaps: string[];
}

export interface HealthCheck {
  key: string;
  title: string;
  level: 'ok' | 'warn' | 'fail';
  detail: string;
}

export interface EvidenceHealth {
  level: 'ok' | 'warn' | 'fail';
  checks: HealthCheck[];
}

// airsdk.types.Finding as the run detail serializes it (not the forensics
// view's Finding, which carries plain-English surface copy the server never
// sends).
export interface CloudFinding {
  detector_id: string;
  title: string;
  severity: string;
  step_id: string;
  step_index: number;
  description: string;
}

export type ApprovalDecision = 'approve' | 'deny';

// A halted TOOL_START waiting on a human (blocked, with a challenge_id).
// pending: nobody has decided. relayed: a decision is stored in AIR Cloud but
// the agent has not written it to its chain yet. approved / denied: the chain
// itself carries the signed HUMAN_APPROVAL.
export interface ChallengeView {
  challenge_id: string;
  step_id: string;
  step_index: number;
  tool_name: string | null;
  tool_args: Record<string, unknown>;
  blocked_reason: string | null;
  content_hash: string;
  status: 'pending' | 'relayed' | 'approved' | 'denied';
  decision: 'approve' | 'deny' | null;
  decided_by: string | null;
  decided_at: string | null;
}

export interface RunDetail {
  summary: RunSummary;
  verification: VerificationResult;
  findings: CloudFinding[];
  timeline: IncidentTimeline;
  health: EvidenceHealth;
  challenges: ChallengeView[];
  console_url: string;
}

export interface ApprovalRequest {
  challenge_id: string;
  decision: ApprovalDecision;
  approved_content_hash: string;
  token: string; // the fresh step-up Auth0 access token, relayed once
}

// POST /v1/runs/{run_id}/approvals. The token is stored server side and never
// echoed back.
export interface ApprovalReceipt {
  workspace_id: string;
  run_id: string;
  challenge_id: string;
  decision: ApprovalDecision;
  approved_content_hash: string;
  approver_sub: string;
  approver_email: string | null;
  submitted_at: string;
}

export interface RunRecordsPage {
  run_id: string;
  count: number;
  offset: number;
  records: AgDRRecord[];
}
