"""``AIRRecorder.wait_for_approval``: a halted agent resumes on a decision made elsewhere.

Two real paths, each exercised end to end against the in-process mock IdP:

- an operator runs ``air approve`` in another terminal; the agent adopts the
  HUMAN_APPROVAL from the chain file and continues the same chain;
- an approver signs in fresh in Flightdeck; AIR Cloud relays the token (a
  real local HTTP server here); the agent verifies it and signs the decision
  with its own key.

Every fail-closed branch leaves the action halted and the chain verifiable.
"""
from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from typer.testing import CliRunner

from airsdk.agdr import Signer, load_chain, verify_chain
from airsdk.cloud_config import CloudConfig
from airsdk.containment import (
    ApprovalInvalidError,
    ApprovalSourceError,
    ApprovalTimeoutError,
    Auth0Verifier,
    BlockedActionError,
    ContainmentPolicy,
    StepUpRequiredError,
)
from airsdk.containment.approval_sources import CloudApprovalSource, RelayedDecision
from airsdk.key_custody import KeyCustodyStatus, verify_key_custody
from airsdk.recorder import AIRRecorder
from airsdk.types import HumanApproval, SignatureMeaning, StepKind, VerificationStatus
from projectair.cli import app

if TYPE_CHECKING:
    from tests.containment.conftest import MockIdP

_SEED = "11" * 32


class _Relay:
    """A stand-in for AIR Cloud's GET /v1/runs/{run_id}/approvals/{challenge_id}."""

    def __init__(self) -> None:
        self.decisions: dict[str, dict[str, Any]] = {}
        self.status_override: int | None = None
        self.requests: list[tuple[str, str | None]] = []
        relay = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                relay.requests.append((self.path, self.headers.get("X-API-Key")))
                challenge_id = self.path.rsplit("/", 1)[-1]
                status = relay.status_override or (200 if challenge_id in relay.decisions else 404)
                body = json.dumps(relay.decisions.get(challenge_id, {"detail": "none"})).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: Any) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def relay() -> Iterator[_Relay]:
    server = _Relay()
    yield server
    server.server.shutdown()


class _Scripted:
    """A source that returns one scripted result per poll."""

    def __init__(self, *results: RelayedDecision | Exception | None) -> None:
        self._results = list(results)

    def poll(self, challenge_id: str) -> RelayedDecision | None:
        result = self._results.pop(0) if self._results else None
        if isinstance(result, Exception):
            raise result
        return result


def _halt(tmp_path: Path, mock_idp: MockIdP, tool: str = "send_email") -> tuple[AIRRecorder, str, Path]:
    log_path = tmp_path / "chain.jsonl"
    rec = AIRRecorder(
        log_path,
        key=_SEED,
        transports=None,
        live=False,
        containment=ContainmentPolicy(step_up_for_actions=[{"tool": "send_email"}, {"tool": "wire_funds"}]),
        auth0_verifier=Auth0Verifier(mock_idp.issuer, mock_idp.audience, jwks_uri=mock_idp.jwks_uri),
    )
    rec.llm_start(prompt="pay the vendor")
    with pytest.raises(StepUpRequiredError) as excinfo:
        rec.tool_start(tool_name=tool, tool_args={"to": "vendor@example.com"})
    return rec, excinfo.value.challenge_id, log_path


def _token(mock_idp: MockIdP, sub: str = "auth0|approver") -> str:
    return mock_idp.issue_token(sub=sub, extra_claims={"jti": uuid.uuid4().hex})


def _halted_hash(log_path: Path) -> str:
    return next(r.content_hash for r in reversed(load_chain(log_path)) if r.payload.blocked)


def _assert_chain_sound(log_path: Path) -> None:
    records = load_chain(log_path)
    assert verify_chain(records).status == VerificationStatus.OK
    assert verify_key_custody(records).status == KeyCustodyStatus.OK


def test_operator_cli_approval_resumes_waiting_agent(tmp_path: Path, mock_idp: MockIdP) -> None:
    rec, challenge_id, log_path = _halt(tmp_path, mock_idp)
    result = CliRunner().invoke(
        app,
        ["approve", "--chain", str(log_path), "--challenge-id", challenge_id,
         "--tenant", urlparse(mock_idp.issuer).netloc, "--audience", mock_idp.audience,
         "--token", _token(mock_idp), "--jwks-uri", mock_idp.jwks_uri, "--issuer", mock_idp.issuer, "--yes"],
        env={"AIRSDK_SIGNING_KEY": _SEED},
    )
    assert result.exit_code == 0, result.output

    resumed = rec.wait_for_approval(challenge_id, timeout=1.0, poll_interval=0.01)
    assert resumed.kind == StepKind.TOOL_START
    assert not resumed.payload.blocked
    assert resumed.payload.tool_name == "send_email"
    rec.tool_end(tool_output="sent")

    kinds = [r.kind for r in load_chain(log_path)]
    assert kinds[-3:] == [StepKind.HUMAN_APPROVAL, StepKind.TOOL_START, StepKind.TOOL_END]
    _assert_chain_sound(log_path)


def test_flightdeck_relay_approval_is_signed_by_the_agent(tmp_path: Path, mock_idp: MockIdP, relay: _Relay) -> None:
    rec, challenge_id, log_path = _halt(tmp_path, mock_idp)
    token = _token(mock_idp)
    relay.decisions[challenge_id] = {
        "challenge_id": challenge_id, "decision": "approve", "approved_content_hash": _halted_hash(log_path),
        "token": token, "approver_sub": "auth0|approver", "submitted_at": "2026-10-19T00:00:00Z",
    }
    source = CloudApprovalSource(CloudConfig(api_key="air_test", url=relay.url), run_id=str(rec.run_id))

    resumed = rec.wait_for_approval(challenge_id, timeout=1.0, poll_interval=0.01, sources=[source])
    assert resumed.payload.tool_name == "send_email"
    assert relay.requests[0] == (f"/v1/runs/{rec.run_id}/approvals/{challenge_id}", "air_test")
    approval_record = load_chain(log_path)[-2]
    approval = approval_record.payload.human_approval
    assert approval is not None
    assert approval.signed_token == token
    assert approval.approved_content_hash == _halted_hash(log_path)
    assert approval_record.signer_key == rec.public_key_hex
    _assert_chain_sound(log_path)


def test_relay_denial_blocks_and_is_signed(tmp_path: Path, mock_idp: MockIdP, relay: _Relay) -> None:
    rec, challenge_id, log_path = _halt(tmp_path, mock_idp)
    relay.decisions[challenge_id] = {
        "challenge_id": challenge_id, "decision": "deny",
        "approved_content_hash": _halted_hash(log_path), "token": _token(mock_idp),
    }
    source = CloudApprovalSource(CloudConfig(api_key="air_test", url=relay.url), run_id=str(rec.run_id))
    with pytest.raises(BlockedActionError, match="denied by"):
        rec.wait_for_approval(challenge_id, timeout=1.0, poll_interval=0.01, sources=[source])
    last = load_chain(log_path)[-1]
    assert last.kind == StepKind.HUMAN_APPROVAL
    assert last.payload.human_approval is not None
    assert last.payload.human_approval.decision == "deny"
    assert last.payload.human_approval.meaning == SignatureMeaning.RESPONSIBILITY
    _assert_chain_sound(log_path)


def test_relay_naming_a_different_record_is_refused(tmp_path: Path, mock_idp: MockIdP) -> None:
    rec, challenge_id, log_path = _halt(tmp_path, mock_idp)
    before = log_path.read_bytes()
    forged = RelayedDecision(decision="approve", token=_token(mock_idp), approved_content_hash="0" * 64)
    with pytest.raises(ApprovalInvalidError, match="halted record is"):
        rec.wait_for_approval(challenge_id, timeout=1.0, poll_interval=0.01, sources=[_Scripted(forged)])
    assert log_path.read_bytes() == before


def test_relay_with_unverifiable_token_is_refused(tmp_path: Path, mock_idp: MockIdP) -> None:
    rec, challenge_id, log_path = _halt(tmp_path, mock_idp)
    before = log_path.read_bytes()
    bad = RelayedDecision(decision="approve", token="not.a.jwt", approved_content_hash=_halted_hash(log_path))  # noqa: S106
    with pytest.raises(ApprovalInvalidError):
        rec.wait_for_approval(challenge_id, timeout=1.0, poll_interval=0.01, sources=[_Scripted(bad)])
    assert log_path.read_bytes() == before


def test_a_token_without_jti_cannot_resolve_two_challenges(tmp_path: Path, mock_idp: MockIdP) -> None:
    rec, first, _ = _halt(tmp_path, mock_idp)
    with pytest.raises(StepUpRequiredError) as excinfo:
        rec.tool_start(tool_name="wire_funds", tool_args={"amount": 5000})
    second = excinfo.value.challenge_id
    token = mock_idp.issue_token(sub="auth0|approver")  # no jti: the digest is the only replay defense
    rec.approve(first, token)
    with pytest.raises(ApprovalInvalidError, match="already been used"):
        rec.approve(second, token)


def test_timeout_leaves_the_challenge_pending(tmp_path: Path, mock_idp: MockIdP) -> None:
    rec, challenge_id, _ = _halt(tmp_path, mock_idp)
    with pytest.raises(ApprovalTimeoutError):
        rec.wait_for_approval(challenge_id, timeout=0.05, poll_interval=0.01, sources=[_Scripted()])
    assert rec.approve(challenge_id, _token(mock_idp)).kind == StepKind.HUMAN_APPROVAL


def test_transient_source_errors_are_retried(tmp_path: Path, mock_idp: MockIdP) -> None:
    rec, challenge_id, log_path = _halt(tmp_path, mock_idp)
    good = RelayedDecision(decision="approve", token=_token(mock_idp), approved_content_hash=_halted_hash(log_path))
    source = _Scripted(ApprovalSourceError("network blip"), None, good)
    resumed = rec.wait_for_approval(challenge_id, timeout=1.0, poll_interval=0.01, sources=[source])
    assert resumed.payload.tool_name == "send_email"


def test_cloud_source_maps_statuses(mock_idp: MockIdP, relay: _Relay) -> None:
    source = CloudApprovalSource(CloudConfig(api_key="k", url=relay.url), run_id="run-1")
    assert source.poll("nothing-yet") is None
    relay.status_override = 500
    with pytest.raises(ApprovalSourceError, match="500"):
        source.poll("c1")
    relay.status_override = None
    relay.decisions["c2"] = {"challenge_id": "someone-else", "decision": "approve",
                             "approved_content_hash": "a" * 64, "token": "t"}
    with pytest.raises(ApprovalSourceError, match="not 'c2'"):
        source.poll("c2")


def test_operator_record_signed_by_another_key_is_refused(tmp_path: Path, mock_idp: MockIdP) -> None:
    rec, challenge_id, log_path = _halt(tmp_path, mock_idp)
    records = load_chain(log_path)
    claims_token = _token(mock_idp)
    approval = HumanApproval(
        challenge_id=challenge_id, decision="approve", approver_sub="auth0|approver", issuer=mock_idp.issuer,
        audience=mock_idp.audience, issued_at=0, expires_at=0, signed_token=claims_token,
        approved_step_id=records[-1].step_id, approved_content_hash=records[-1].content_hash,
    )
    forger = Signer(Ed25519PrivateKey.generate(), prev_hash=records[-1].content_hash)
    forged = forger.sign(kind=StepKind.HUMAN_APPROVAL, payload={"challenge_id": challenge_id, "human_approval": approval})
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(forged.model_dump_json(exclude_none=True) + "\n")
    with pytest.raises(ApprovalInvalidError, match="not signed by this chain's key"):
        rec.wait_for_approval(challenge_id, timeout=1.0, poll_interval=0.01)


def test_operator_cli_denial_blocks_waiting_agent(tmp_path: Path, mock_idp: MockIdP) -> None:
    rec, challenge_id, log_path = _halt(tmp_path, mock_idp)
    result = CliRunner().invoke(
        app,
        ["approve", "--chain", str(log_path), "--challenge-id", challenge_id,
         "--tenant", urlparse(mock_idp.issuer).netloc, "--audience", mock_idp.audience,
         "--token", _token(mock_idp), "--jwks-uri", mock_idp.jwks_uri, "--issuer", mock_idp.issuer,
         "--deny", "--yes"],
        env={"AIRSDK_SIGNING_KEY": _SEED},
    )
    assert result.exit_code == 0, result.output
    assert "You are denying a halted action" in result.output
    assert "HUMAN_APPROVAL (deny) appended" in result.output
    with pytest.raises(BlockedActionError, match="denied by"):
        rec.wait_for_approval(challenge_id, timeout=1.0, poll_interval=0.01)
    approval = load_chain(log_path)[-1].payload.human_approval
    assert approval is not None
    assert approval.decision == "deny"
    assert approval.meaning == SignatureMeaning.RESPONSIBILITY
    rec.llm_start(prompt="tell the user the payment was refused")
    _assert_chain_sound(log_path)
