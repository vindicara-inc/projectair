"""Challenge detection and status, as pure functions over a chain."""

from __future__ import annotations

from airsdk.types import AgDRPayload, StepKind

from tests.unit.cloud.approval_helpers import challenge_chain, human_approval
from vindicara.cloud.approval_store import ApprovalDecision, token_digest
from vindicara.cloud.challenges import chain_resolution, challenge_views, find_challenge, is_challenge


def _decision(challenge_id: str = "ch_1", email: str | None = "a@acme.io") -> ApprovalDecision:
    return ApprovalDecision(
        workspace_id="ws",
        run_id="run",
        challenge_id=challenge_id,
        decision="approve",
        approved_content_hash="0" * 64,
        approver_sub="auth0|a",
        approver_email=email,
        submitted_at="2026-10-19T00:00:00Z",
        token="t",
        token_sha256=token_digest("t"),
    )


def test_only_blocked_tool_starts_with_a_challenge_id_are_challenges() -> None:
    _, records = challenge_chain()
    _, hard = challenge_chain(hard_block=True)
    assert [is_challenge(r) for r in records] == [False, False, True]
    assert not is_challenge(hard[-1])
    assert find_challenge(records, "ch_1") is records[-1]
    assert find_challenge(records, "ch_2") is None
    assert find_challenge(hard, "ch_1") is None
    assert challenge_views(hard, []) == []


def test_pending_then_relayed_then_on_chain() -> None:
    signer, records = challenge_chain()
    [pending] = challenge_views(records, [])
    assert pending.status == "pending"
    assert pending.decided_by is None
    assert pending.decision is None
    [relayed] = challenge_views(records, [_decision()])
    assert relayed.status == "relayed"
    assert relayed.decided_by == "a@acme.io"
    assert relayed.decision == "approve"
    assert relayed.decided_at == "2026-10-19T00:00:00Z"
    resolution = human_approval(signer, "ch_1", "deny", email=None)
    [denied] = challenge_views([*records, resolution], [_decision()])
    assert denied.status == "denied"
    assert denied.decision == "deny"
    assert denied.decided_by == "auth0|operator"
    assert denied.decided_at == resolution.timestamp


def test_relayed_falls_back_to_subject_and_ignores_other_challenges() -> None:
    _, records = challenge_chain()
    [view] = challenge_views(records, [_decision(email=None), _decision("ch_other")])
    assert view.status == "relayed"
    assert view.decided_by == "auth0|a"


def test_resolution_matches_payload_or_embedded_challenge_id() -> None:
    signer, records = challenge_chain()
    embedded_only = human_approval(signer, "ch_1", "approve")
    embedded_only = embedded_only.model_copy(
        update={"payload": embedded_only.payload.model_copy(update={"challenge_id": None})}
    )
    assert chain_resolution([*records, embedded_only], "ch_1") is embedded_only
    unrelated = signer.sign(StepKind.HUMAN_APPROVAL, AgDRPayload(challenge_id="ch_9"))
    assert chain_resolution([*records, unrelated], "ch_1") is None
    [view] = challenge_views([*records, embedded_only], [])
    assert view.status == "approved"
    assert view.decision == "approve"
