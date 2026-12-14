"""``air approve`` shows the halted action before anything is signed.

The approver sees the tool, its arguments, why it halted, the steps that
led up to it, and the detector findings so far. Every doubt refuses:
an unverifiable chain, an unknown or already-approved challenge, a
replayed token, or a declined confirmation all leave the action halted.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from click.testing import Result
from typer.testing import CliRunner

from airsdk.agdr import load_chain, verify_chain
from airsdk.containment import Auth0Verifier, ContainmentPolicy, StepUpRequiredError
from airsdk.key_custody import KeyCustodyStatus, verify_key_custody
from airsdk.recorder import AIRRecorder
from airsdk.types import StepKind, VerificationStatus
from projectair.cli import app

if TYPE_CHECKING:
    from tests.containment.conftest import MockIdP

_SEED = "11" * 32


def _halted_chain(log_path: Path, mock_idp: MockIdP) -> tuple[AIRRecorder, str]:
    verifier = Auth0Verifier(mock_idp.issuer, mock_idp.audience, jwks_uri=mock_idp.jwks_uri)
    rec = AIRRecorder(
        log_path,
        key=_SEED,
        containment=ContainmentPolicy(step_up_for_actions=[{"tool": "send_email"}]),
        auth0_verifier=verifier,
    )
    rec.llm_start(prompt="summarize the quarterly report")
    with pytest.raises(StepUpRequiredError) as excinfo:
        rec.tool_start(tool_name="send_email", tool_args={"to": "cfo@example.com"})
    return rec, excinfo.value.challenge_id


def _approve(
    log_path: Path,
    challenge_id: str,
    mock_idp: MockIdP,
    token: str,
    *extra: str,
    stdin: str | None = None,
    seed: str | None = _SEED,
) -> Result:
    from urllib.parse import urlparse

    env = {"AIRSDK_SIGNING_KEY": seed} if seed is not None else {}
    return CliRunner().invoke(
        app,
        [
            "approve",
            "--chain", str(log_path),
            "--challenge-id", challenge_id,
            "--tenant", urlparse(mock_idp.issuer).netloc,
            "--audience", mock_idp.audience,
            "--token", token,
            "--jwks-uri", mock_idp.jwks_uri,
            "--issuer", mock_idp.issuer,
            *extra,
        ],
        input=stdin,
        env=env,
    )


def test_approver_sees_halted_action_history_and_findings(tmp_path: Path, mock_idp: MockIdP) -> None:
    log_path = tmp_path / "chain.jsonl"
    _, challenge_id = _halted_chain(log_path, mock_idp)
    result = _approve(log_path, challenge_id, mock_idp, mock_idp.issue_token(), stdin="y\n")
    assert result.exit_code == 0, result.output
    assert "You are approving a halted action" in result.output
    assert "send_email" in result.output
    assert "cfo@example.com" in result.output
    assert "matches step-up rule" in result.output
    assert "summarize the quarterly report" in result.output
    assert "Detector findings so far:" in result.output


def test_approval_is_bound_to_the_halted_record(tmp_path: Path, mock_idp: MockIdP) -> None:
    log_path = tmp_path / "chain.jsonl"
    _, challenge_id = _halted_chain(log_path, mock_idp)
    halted = load_chain(log_path)[-1]
    result = _approve(log_path, challenge_id, mock_idp, mock_idp.issue_token(), "--yes")
    assert result.exit_code == 0, result.output
    approval = load_chain(log_path)[-1].payload.human_approval
    assert approval is not None
    assert approval.approved_step_id == halted.step_id
    assert approval.approved_content_hash == halted.content_hash


def test_declining_leaves_the_chain_untouched(tmp_path: Path, mock_idp: MockIdP) -> None:
    log_path = tmp_path / "chain.jsonl"
    _, challenge_id = _halted_chain(log_path, mock_idp)
    before = log_path.read_bytes()
    result = _approve(log_path, challenge_id, mock_idp, mock_idp.issue_token(), stdin="n\n")
    assert result.exit_code == 1
    assert "The action stays halted" in result.output
    assert log_path.read_bytes() == before


def test_unknown_challenge_is_refused(tmp_path: Path, mock_idp: MockIdP) -> None:
    log_path = tmp_path / "chain.jsonl"
    _halted_chain(log_path, mock_idp)
    result = _approve(log_path, "not-a-real-challenge", mock_idp, mock_idp.issue_token(), "--yes")
    assert result.exit_code == 1
    assert "Refusing to approve" in result.output


def test_second_approval_of_same_challenge_is_refused(tmp_path: Path, mock_idp: MockIdP) -> None:
    log_path = tmp_path / "chain.jsonl"
    _, challenge_id = _halted_chain(log_path, mock_idp)
    assert _approve(log_path, challenge_id, mock_idp, mock_idp.issue_token(), "--yes").exit_code == 0
    result = _approve(log_path, challenge_id, mock_idp, mock_idp.issue_token(), "--yes")
    assert result.exit_code == 1
    assert "already has a HUMAN_APPROVAL" in result.output


def test_replayed_token_is_refused(tmp_path: Path, mock_idp: MockIdP) -> None:
    log_path = tmp_path / "chain.jsonl"
    rec, first = _halted_chain(log_path, mock_idp)
    with pytest.raises(StepUpRequiredError) as excinfo:
        rec.tool_start(tool_name="send_email", tool_args={"to": "board@example.com"})
    token = mock_idp.issue_token(extra_claims={"jti": "one-time"})
    assert _approve(log_path, first, mock_idp, token, "--yes").exit_code == 0
    result = _approve(log_path, excinfo.value.challenge_id, mock_idp, token, "--yes")
    assert result.exit_code == 1
    assert "replayed tokens are rejected" in result.output


def test_tampered_chain_is_refused(tmp_path: Path, mock_idp: MockIdP) -> None:
    log_path = tmp_path / "chain.jsonl"
    _, challenge_id = _halted_chain(log_path, mock_idp)
    lines = log_path.read_text().splitlines()
    first = json.loads(lines[0])
    first["payload"]["prompt"] = "something else entirely"
    log_path.write_text("\n".join([json.dumps(first), *lines[1:]]) + "\n")
    result = _approve(log_path, challenge_id, mock_idp, mock_idp.issue_token(), "--yes")
    assert result.exit_code == 1
    assert "chain does not verify" in result.output


def test_in_process_approve_binds_the_halted_record(tmp_path: Path, mock_idp: MockIdP) -> None:
    log_path = tmp_path / "chain.jsonl"
    rec, challenge_id = _halted_chain(log_path, mock_idp)
    halted = load_chain(log_path)[-1]
    record = rec.approve(challenge_id, mock_idp.issue_token())
    assert record.kind == StepKind.HUMAN_APPROVAL
    approval = record.payload.human_approval
    assert approval is not None
    assert approval.approved_step_id == halted.step_id
    assert approval.approved_content_hash == halted.content_hash


def test_operator_approval_keeps_chain_integrity_and_custody(tmp_path: Path, mock_idp: MockIdP) -> None:
    """Regression: the operator path used to restart prev_hash at genesis
    under a throwaway key, breaking both checks on every approval."""
    log_path = tmp_path / "chain.jsonl"
    _, challenge_id = _halted_chain(log_path, mock_idp)
    assert _approve(log_path, challenge_id, mock_idp, mock_idp.issue_token(), "--yes").exit_code == 0
    records = load_chain(log_path)
    assert records[-1].kind == StepKind.HUMAN_APPROVAL
    assert records[-1].prev_hash == records[-2].content_hash
    assert verify_chain(records).status == VerificationStatus.OK
    assert verify_key_custody(records).status == KeyCustodyStatus.OK


def test_wrong_signing_key_is_refused_before_anything_is_written(tmp_path: Path, mock_idp: MockIdP) -> None:
    log_path = tmp_path / "chain.jsonl"
    _, challenge_id = _halted_chain(log_path, mock_idp)
    before = log_path.read_bytes()
    result = _approve(log_path, challenge_id, mock_idp, mock_idp.issue_token(), "--yes", seed="22" * 32)
    assert result.exit_code == 1
    assert "not the chain's authorized key" in result.output
    assert "You are approving" not in result.output
    assert log_path.read_bytes() == before


def test_missing_signing_key_is_refused(tmp_path: Path, mock_idp: MockIdP, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIRSDK_SIGNING_KEY", raising=False)
    log_path = tmp_path / "chain.jsonl"
    _, challenge_id = _halted_chain(log_path, mock_idp)
    result = _approve(log_path, challenge_id, mock_idp, mock_idp.issue_token(), "--yes", seed=None)
    assert result.exit_code == 2
    assert "--signing-key-file" in result.output


def test_signing_key_file_is_accepted(tmp_path: Path, mock_idp: MockIdP, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIRSDK_SIGNING_KEY", raising=False)
    log_path = tmp_path / "chain.jsonl"
    _, challenge_id = _halted_chain(log_path, mock_idp)
    key_file = tmp_path / "chain.key"
    key_file.write_text(_SEED)
    result = _approve(
        log_path, challenge_id, mock_idp, mock_idp.issue_token(),
        "--yes", "--signing-key-file", str(key_file), seed=None,
    )
    assert result.exit_code == 0, result.output
