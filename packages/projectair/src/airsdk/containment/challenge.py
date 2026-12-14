"""Context for a pending step-up challenge, read from the chain on disk.

An approver should never sign off on a bare challenge id. Before an
approval is accepted, the operator surface (``air approve``) loads the
chain, finds the halted TOOL_START that carries the challenge id, and
shows the person what they are authorizing: the halted action, the
steps that led up to it, and any detector findings so far.

The context is fail-closed. A chain that does not verify, a challenge
id that is not on the chain, or a challenge that already carries a
HUMAN_APPROVAL all refuse rather than fall through to approval.
"""
from __future__ import annotations

from dataclasses import dataclass

from airsdk.agdr import verify_chain
from airsdk.containment.exceptions import ApprovalInvalidError, ChallengeNotFoundError
from airsdk.detections import run_detectors
from airsdk.types import AgDRRecord, Finding, StepKind, VerificationStatus

DEFAULT_HISTORY = 5


@dataclass(frozen=True)
class ChallengeContext:
    """What an approver is shown before signing off on a challenge."""

    challenge_id: str
    halted: AgDRRecord
    halted_index: int
    history: list[AgDRRecord]
    findings: list[Finding]
    total_records: int


def load_challenge_context(
    records: list[AgDRRecord],
    challenge_id: str,
    *,
    history: int = DEFAULT_HISTORY,
) -> ChallengeContext:
    """Build the approval context for ``challenge_id`` from ``records``.

    Raises ``ApprovalInvalidError`` when the chain does not verify or the
    challenge was already approved, and ``ChallengeNotFoundError`` when no
    halted TOOL_START on the chain carries ``challenge_id``.
    """
    verification = verify_chain(records)
    if verification.status != VerificationStatus.OK:
        raise ApprovalInvalidError(
            f"chain does not verify ({verification.status.value}); "
            "refusing to approve against an untrustworthy chain",
        )
    halted_index = _find_halted(records, challenge_id)
    if _already_approved(records, challenge_id):
        raise ApprovalInvalidError(
            f"challenge {challenge_id!r} already has a HUMAN_APPROVAL on the chain",
        )
    upto = records[: halted_index + 1]
    return ChallengeContext(
        challenge_id=challenge_id,
        halted=records[halted_index],
        halted_index=halted_index,
        history=records[max(0, halted_index - history) : halted_index],
        findings=run_detectors(upto),
        total_records=len(records),
    )


def token_jti_already_used(records: list[AgDRRecord], jti: str | None) -> bool:
    """True when an approval on the chain already consumed ``jti``."""
    if jti is None:
        return False
    for record in records:
        approval = record.payload.human_approval if record.kind == StepKind.HUMAN_APPROVAL else None
        if approval is not None and approval.token_jti == jti:
            return True
    return False


def _find_halted(records: list[AgDRRecord], challenge_id: str) -> int:
    for index, record in enumerate(records):
        payload = record.payload
        if (
            record.kind == StepKind.TOOL_START
            and payload.blocked
            and payload.challenge_id == challenge_id
        ):
            return index
    raise ChallengeNotFoundError(
        f"no halted tool_start on the chain carries challenge {challenge_id!r}",
    )


def _already_approved(records: list[AgDRRecord], challenge_id: str) -> bool:
    return any(
        record.kind == StepKind.HUMAN_APPROVAL and record.payload.challenge_id == challenge_id
        for record in records
    )
