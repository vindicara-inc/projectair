"""Challenges on a chain: halted actions a human may approve, and their status.

A challenge is a ``tool_start`` record with ``payload.blocked`` true and a
``payload.challenge_id``. A blocked ``tool_start`` without a challenge id is a
hard block and never approvable. The chain resolves a challenge with a later
``human_approval`` record carrying the same ``challenge_id``.

Status, from strongest evidence to weakest:

- ``approved`` / ``denied``  the chain carries the signed HUMAN_APPROVAL.
- ``relayed``                a decision is stored in AIR Cloud but the agent
                             has not written it to the chain yet.
- ``pending``                neither.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from airsdk.types import AgDRRecord, StepKind
from pydantic import BaseModel, ConfigDict, Field, JsonValue

from vindicara.cloud.approval_store import Decision  # noqa: TC001 (pydantic resolves the field type at runtime)

if TYPE_CHECKING:
    from collections.abc import Iterable

    from vindicara.cloud.approval_store import ApprovalDecision

ChallengeStatus = Literal["pending", "relayed", "approved", "denied"]


class ChallengeView(BaseModel):
    """One halted action as the run page shows it."""

    model_config = ConfigDict(extra="forbid")

    challenge_id: str
    step_id: str
    step_index: int
    tool_name: str | None
    tool_args: dict[str, JsonValue] = Field(default_factory=dict)
    blocked_reason: str | None
    content_hash: str
    status: ChallengeStatus
    decision: Decision | None = None  # None while pending
    decided_by: str | None = None
    decided_at: str | None = None


def is_challenge(record: AgDRRecord) -> bool:
    payload = record.payload
    return record.kind == StepKind.TOOL_START and payload.blocked is True and bool(payload.challenge_id)


def find_challenge(records: list[AgDRRecord], challenge_id: str) -> AgDRRecord | None:
    """The blocked ``tool_start`` that carries ``challenge_id``, if the chain has one."""
    return next((r for r in records if is_challenge(r) and r.payload.challenge_id == challenge_id), None)


def chain_resolution(records: list[AgDRRecord], challenge_id: str) -> AgDRRecord | None:
    """The ``human_approval`` record that resolves ``challenge_id`` on the chain, if any."""
    for record in records:
        if record.kind != StepKind.HUMAN_APPROVAL:
            continue
        if record.payload.challenge_id == challenge_id:
            return record
        approval = record.payload.human_approval
        if approval is not None and approval.challenge_id == challenge_id:
            return record
    return None


def _on_chain(challenge: ChallengeView, resolution: AgDRRecord) -> ChallengeView:
    approval = resolution.payload.human_approval
    approved = approval is not None and approval.decision == "approve"
    return challenge.model_copy(
        update={
            "status": "approved" if approved else "denied",
            "decision": "approve" if approved else "deny",
            "decided_by": (approval.approver_email or approval.approver_sub) if approval is not None else None,
            "decided_at": resolution.timestamp,
        }
    )


def challenge_views(records: list[AgDRRecord], decisions: Iterable[ApprovalDecision]) -> list[ChallengeView]:
    """Every challenge in ``records`` (already in chain order) with its status."""
    stored = {d.challenge_id: d for d in decisions}
    views: list[ChallengeView] = []
    for index, record in enumerate(records):
        if not is_challenge(record):
            continue
        challenge_id = str(record.payload.challenge_id)
        view = ChallengeView(
            challenge_id=challenge_id,
            step_id=record.step_id,
            step_index=index,
            tool_name=record.payload.tool_name,
            tool_args=record.payload.tool_args or {},
            blocked_reason=record.payload.blocked_reason,
            content_hash=record.content_hash,
            status="pending",
        )
        resolution = chain_resolution(records, challenge_id)
        relayed = stored.get(challenge_id)
        if resolution is not None:
            view = _on_chain(view, resolution)
        elif relayed is not None:
            decided_by = relayed.approver_email or relayed.approver_sub
            view = view.model_copy(
                update={
                    "status": "relayed",
                    "decision": relayed.decision,
                    "decided_by": decided_by,
                    "decided_at": relayed.submitted_at,
                }
            )
        views.append(view)
    return views


__all__ = ["ChallengeStatus", "ChallengeView", "chain_resolution", "challenge_views", "find_challenge", "is_challenge"]
