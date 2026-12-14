"""Pending step-up challenges and the human decisions that resolve them.

The recorder owns the chain; this desk owns the approval rules. Every path
that resolves a challenge goes through ``_admit``, so the same checks hold
whether the decision came from the agent's own process, from ``air approve``
via the chain file, or from Flightdeck via the AIR Cloud relay:

- the challenge is pending in this process;
- the decision names the exact halted record (``approved_content_hash``);
- the IdP token verifies against the configured ``Auth0Verifier``;
- the token has never resolved another challenge, by ``jti`` when it has
  one and by SHA-256 digest of the raw token always. Access tokens often
  carry no ``jti``, so the digest is what makes every token single-use.

A decision that fails any check raises ``ApprovalInvalidError`` and the
action stays halted.
"""
from __future__ import annotations

import hashlib
import logging
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from airsdk.agdr import verify_record
from airsdk.containment.approval_sources import ApprovalSource, RelayedDecision
from airsdk.containment.auth0 import Auth0Claims, Auth0Verifier
from airsdk.containment.exceptions import (
    ApprovalInvalidError,
    ApprovalSourceError,
    ApprovalTimeoutError,
    BlockedActionError,
    ChallengeNotFoundError,
)
from airsdk.types import AgDRRecord, HumanApproval, SignatureMeaning, StepKind

_log = logging.getLogger(__name__)

Emit = Callable[[StepKind, dict[str, Any]], AgDRRecord]
Adopt = Callable[[AgDRRecord], None]


@dataclass(frozen=True)
class PendingAction:
    """A halted tool call waiting for a human, and the record that halted it."""

    tool_name: str
    tool_args: dict[str, Any]
    extra: dict[str, Any]
    step_id: str
    content_hash: str


@dataclass(frozen=True)
class Resolution:
    """The HUMAN_APPROVAL that resolved a challenge and, on approve, the resumed TOOL_START."""

    approval: AgDRRecord
    resumed: AgDRRecord | None


class ApprovalDesk:
    """Holds pending challenges for one recorder and resolves them."""

    def __init__(self, verifier: Auth0Verifier | None, *, emit: Emit, adopt: Adopt) -> None:
        self._verifier = verifier
        self._emit = emit
        self._adopt = adopt
        self._pending: dict[str, PendingAction] = {}
        self._consumed_jtis: set[str] = set()
        self._consumed_digests: set[str] = set()

    def register(self, challenge_id: str, halted: AgDRRecord, *, tool_name: str,
                 tool_args: dict[str, Any], extra: dict[str, Any]) -> None:
        self._pending[challenge_id] = PendingAction(
            tool_name=tool_name, tool_args=tool_args, extra=extra,
            step_id=halted.step_id, content_hash=halted.content_hash,
        )

    def is_pending(self, challenge_id: str) -> bool:
        return challenge_id in self._pending

    def approve(self, challenge_id: str, token: str, *, meaning: SignatureMeaning = SignatureMeaning.APPROVAL,
                expected_content_hash: str | None = None) -> Resolution:
        """Verify ``token``, sign the approval, and resume the halted action."""
        return self._decide(challenge_id, token, "approve", meaning, expected_content_hash)

    def deny(self, challenge_id: str, token: str, *, meaning: SignatureMeaning = SignatureMeaning.RESPONSIBILITY,
             expected_content_hash: str | None = None) -> Resolution:
        """Verify ``token`` and sign a denial. The action is never resumed.

        The default meaning is responsibility: the signer owns the decision to
        stop the action, which is what a denial asserts.
        """
        return self._decide(challenge_id, token, "deny", meaning, expected_content_hash)

    def adopt(self, challenge_id: str, record: AgDRRecord) -> Resolution:
        """Accept a HUMAN_APPROVAL another process signed onto this chain."""
        approval = record.payload.human_approval
        if record.kind != StepKind.HUMAN_APPROVAL or approval is None or approval.challenge_id != challenge_id:
            raise ApprovalInvalidError(f"record {record.step_id} is not a decision for challenge {challenge_id!r}")
        ok, reason = verify_record(record)
        if not ok:
            raise ApprovalInvalidError(f"operator approval {record.step_id} does not verify: {reason}")
        if approval.approved_content_hash is None:
            raise ApprovalInvalidError(f"operator approval {record.step_id} does not name the halted record")
        claims = self._admit(challenge_id, approval.signed_token, approval.approved_content_hash)
        if claims.sub != approval.approver_sub:
            raise ApprovalInvalidError(f"operator approval {record.step_id} names a different approver than its token")
        self._adopt(record)
        pending = self._pending.pop(challenge_id)
        resumed = self._resume(pending) if approval.decision == "approve" else None
        return Resolution(approval=record, resumed=resumed)

    def wait(self, challenge_id: str, sources: Sequence[ApprovalSource], *, timeout: float, poll_interval: float,
             sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic) -> AgDRRecord:
        """Poll ``sources`` until a decision resolves ``challenge_id``.

        Returns the resumed TOOL_START on approve. Raises ``BlockedActionError``
        on deny, ``ApprovalTimeoutError`` when nothing arrives in time, and
        ``ApprovalInvalidError`` (never retried) when a decision fails a check.
        """
        if not self.is_pending(challenge_id):
            raise ChallengeNotFoundError(f"challenge {challenge_id!r} is not pending")
        deadline = clock() + timeout
        while True:
            for source in sources:
                try:
                    decision = source.poll(challenge_id)
                except ApprovalSourceError as exc:
                    _log.warning("airsdk.approvals source unavailable", extra={"challenge_id": challenge_id, "error": str(exc)})
                    continue
                if decision is not None:
                    return self._finish(challenge_id, self._apply(challenge_id, decision))
            if clock() >= deadline:
                raise ApprovalTimeoutError(f"no decision for challenge {challenge_id!r} within {timeout:.0f}s")
            sleep(poll_interval)

    def _apply(self, challenge_id: str, decision: RelayedDecision) -> Resolution:
        if decision.record is not None:
            return self.adopt(challenge_id, decision.record)
        if decision.decision == "approve":
            return self.approve(challenge_id, decision.token, expected_content_hash=decision.approved_content_hash)
        if decision.decision == "deny":
            return self.deny(challenge_id, decision.token, expected_content_hash=decision.approved_content_hash)
        raise ApprovalInvalidError(f"unknown decision {decision.decision!r} for challenge {challenge_id!r}")

    @staticmethod
    def _finish(challenge_id: str, resolution: Resolution) -> AgDRRecord:
        if resolution.resumed is not None:
            return resolution.resumed
        approval = resolution.approval.payload.human_approval
        who = (approval.approver_email or approval.approver_sub) if approval is not None else "unknown"
        raise BlockedActionError(f"challenge {challenge_id!r} was denied by {who}")

    def _decide(self, challenge_id: str, token: str, decision: str, meaning: SignatureMeaning,
                expected_content_hash: str | None) -> Resolution:
        claims = self._admit(challenge_id, token, expected_content_hash)
        pending = self._pending[challenge_id]
        approval = HumanApproval(
            challenge_id=challenge_id, decision=decision, approver_sub=claims.sub, approver_email=claims.email,
            issuer=claims.issuer, audience=claims.audience, token_jti=claims.jti, issued_at=claims.issued_at,
            expires_at=claims.expires_at, signed_token=token, meaning=meaning,
            approved_step_id=pending.step_id, approved_content_hash=pending.content_hash,
        )
        record = self._emit(StepKind.HUMAN_APPROVAL, {"challenge_id": challenge_id, "human_approval": approval})
        self._pending.pop(challenge_id)
        resumed = self._resume(pending) if decision == "approve" else None
        return Resolution(approval=record, resumed=resumed)

    def _admit(self, challenge_id: str, token: str, expected_content_hash: str | None) -> Auth0Claims:
        """Run every check a decision must pass, then mark the token consumed."""
        if self._verifier is None:
            raise ChallengeNotFoundError("no Auth0Verifier configured; pass auth0_verifier= to AIRRecorder")
        pending = self._pending.get(challenge_id)
        if pending is None:
            raise ChallengeNotFoundError(
                f"challenge {challenge_id!r} is not pending; either expired, already resolved, or never issued",
            )
        if expected_content_hash is not None and expected_content_hash != pending.content_hash:
            raise ApprovalInvalidError(
                f"decision for challenge {challenge_id!r} names record {expected_content_hash}, "
                f"but the halted record is {pending.content_hash}",
            )
        claims = self._verifier.verify(token)
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if digest in self._consumed_digests or (claims.jti is not None and claims.jti in self._consumed_jtis):
            raise ApprovalInvalidError("approval token has already been used; replayed approval tokens are rejected")
        self._consumed_digests.add(digest)
        if claims.jti is not None:
            self._consumed_jtis.add(claims.jti)
        return claims

    def _resume(self, pending: PendingAction) -> AgDRRecord:
        fields: dict[str, Any] = {"tool_name": pending.tool_name, "tool_args": pending.tool_args, **pending.extra}
        return self._emit(StepKind.TOOL_START, fields)
