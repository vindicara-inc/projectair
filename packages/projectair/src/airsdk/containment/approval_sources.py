"""Where a halted agent looks for the human decision on its challenge.

Two sources ship:

- ``ChainFileApprovalSource``: ``air approve`` run by an operator in another
  terminal signs the HUMAN_APPROVAL onto the chain file with the chain's key.
  The agent reads it back and adopts it.
- ``CloudApprovalSource``: an approver in Flightdeck signs in fresh and AIR
  Cloud relays the resulting IdP token. The agent fetches it from
  ``GET /v1/runs/{run_id}/approvals/{challenge_id}``, verifies it itself, and
  signs the HUMAN_APPROVAL with its own key. The relay cannot forge a
  decision: it cannot mint a token the agent's verifier accepts.

A source returns ``None`` while nothing has arrived and raises
``ApprovalSourceError`` when it could not be read this time.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ConfigDict, ValidationError

from airsdk.agdr import load_chain
from airsdk.cloud_config import CloudConfig
from airsdk.containment.exceptions import ApprovalSourceError
from airsdk.types import AgDRRecord, StepKind

DEFAULT_TIMEOUT_SECONDS = 10.0


@dataclass(frozen=True)
class RelayedDecision:
    """A human decision as a source found it, before any verification.

    ``record`` is set when an operator already signed the decision onto the
    chain; otherwise the agent signs it from ``token``.
    """

    decision: str
    token: str
    approved_content_hash: str | None
    record: AgDRRecord | None = None


class ApprovalSource(Protocol):
    def poll(self, challenge_id: str) -> RelayedDecision | None: ...


class ChainFileApprovalSource:
    """Reads operator-signed HUMAN_APPROVAL records from the chain file."""

    def __init__(self, log_path: str | Path) -> None:
        self._log_path = Path(log_path)

    def poll(self, challenge_id: str) -> RelayedDecision | None:
        if not self._log_path.exists():
            return None
        try:
            records = load_chain(self._log_path)
        except ValueError as exc:
            # A record mid-write leaves a partial trailing line; read again next tick.
            raise ApprovalSourceError(f"chain file not readable yet: {exc}") from exc
        for record in records:
            approval = record.payload.human_approval
            if record.kind == StepKind.HUMAN_APPROVAL and approval is not None and approval.challenge_id == challenge_id:
                return RelayedDecision(
                    decision=approval.decision,
                    token=approval.signed_token,
                    approved_content_hash=approval.approved_content_hash,
                    record=record,
                )
        return None


class _CloudDecision(BaseModel):
    model_config = ConfigDict(extra="ignore")

    challenge_id: str
    decision: str
    approved_content_hash: str
    token: str


class CloudApprovalSource:
    """Polls AIR Cloud for a decision an approver submitted in Flightdeck."""

    def __init__(self, config: CloudConfig, run_id: str, *, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> None:
        self._config = config
        self._run_id = run_id
        self._timeout = timeout

    def poll(self, challenge_id: str) -> RelayedDecision | None:
        url = (
            f"{self._config.url.rstrip('/')}/v1/runs/{urllib.parse.quote(self._run_id, safe='')}"
            f"/approvals/{urllib.parse.quote(challenge_id, safe='')}"
        )
        request = urllib.request.Request(  # noqa: S310 (operator-configured https base URL)
            url, headers={"X-API-Key": self._config.api_key, "Accept": "application/json"}, method="GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:  # noqa: S310
                body = response.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise ApprovalSourceError(f"AIR Cloud answered {exc.code} for challenge {challenge_id!r}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ApprovalSourceError(f"AIR Cloud unreachable: {exc}") from exc
        try:
            decision = _CloudDecision.model_validate(json.loads(body))
        except (ValueError, ValidationError) as exc:
            raise ApprovalSourceError(f"AIR Cloud sent an unreadable decision: {exc}") from exc
        if decision.challenge_id != challenge_id:
            raise ApprovalSourceError(f"AIR Cloud answered for {decision.challenge_id!r}, not {challenge_id!r}")
        return RelayedDecision(
            decision=decision.decision, token=decision.token, approved_content_hash=decision.approved_content_hash,
        )
