"""Approval relay: decisions a human submitted for a halted action.

AIR Cloud never writes to a chain. When a step-up rule halts an agent, a
human approves or denies in the console; the decision (with the fresh
identity-provider token behind it) is stored here keyed by
``(workspace, run, challenge)``. The agent polls for it, re-verifies the token
against the identity provider itself, and signs the HUMAN_APPROVAL record with
its own key. Once that record lands, the chain is the evidence and this row is
only the relay.

One decision per challenge: ``put_new`` refuses to overwrite, so a second
click (or a second browser) cannot replace the first decision.

The token is a live sign-in credential for the approver, so it is handled
as one: its SHA-256 is kept on every row and ``is_approval_token`` lets the
sign-in routes refuse it, and ``erase_token`` drops the token itself once the
chain carries the decision (the digest stays, so the refusal still holds).
"""

from __future__ import annotations

import hashlib
import threading
from typing import Literal, Protocol, Self, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, model_validator

Decision = Literal["approve", "deny"]


class ApprovalConflictError(Exception):
    """A decision is already stored for this (workspace, run, challenge)."""


class ApprovalView(BaseModel):
    """What the console sees after submitting: everything except the token."""

    model_config = ConfigDict(extra="forbid")

    workspace_id: str
    run_id: str
    challenge_id: str
    decision: Decision
    approved_content_hash: str
    approver_sub: str
    approver_email: str | None
    submitted_at: str


def token_digest(token: str) -> str:
    """Hex SHA-256 of a raw identity-provider token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class ApprovalDecision(ApprovalView):
    """The stored decision. ``token`` is handed only to the polling agent, and
    is ``None`` once erased; ``token_sha256`` is kept for the life of the row."""

    token: str | None = None
    token_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def _digest_matches_token(self) -> Self:
        if self.token is not None and token_digest(self.token) != self.token_sha256:
            raise ValueError("token_sha256 does not match token")
        return self

    def view(self) -> ApprovalView:
        return ApprovalView(**self.model_dump(exclude={"token", "token_sha256"}))


def run_key(workspace_id: str, run_id: str) -> str:
    return f"{workspace_id}#{run_id}"


@runtime_checkable
class ApprovalStore(Protocol):
    def get(self, workspace_id: str, run_id: str, challenge_id: str) -> ApprovalDecision | None: ...
    def for_run(self, workspace_id: str, run_id: str) -> list[ApprovalDecision]: ...
    def put_new(self, decision: ApprovalDecision) -> None:
        """Store ``decision``; raise ``ApprovalConflictError`` if one already exists."""
        ...

    def is_approval_token(self, digest: str) -> bool:
        """Whether any stored decision was made with the token whose SHA-256 is ``digest``."""
        ...

    def erase_token(self, workspace_id: str, run_id: str, challenge_id: str) -> bool:
        """Drop the stored token, keeping its digest; ``False`` when there is no such decision."""
        ...


class InMemoryApprovalStore:
    """Thread-safe dict-backed approval store. Tests and local dev only."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], ApprovalDecision] = {}
        self._digests: set[str] = set()
        self._lock = threading.Lock()

    def get(self, workspace_id: str, run_id: str, challenge_id: str) -> ApprovalDecision | None:
        with self._lock:
            return self._items.get((run_key(workspace_id, run_id), challenge_id))

    def for_run(self, workspace_id: str, run_id: str) -> list[ApprovalDecision]:
        wanted = run_key(workspace_id, run_id)
        with self._lock:
            return [d for (key, _), d in self._items.items() if key == wanted]

    def put_new(self, decision: ApprovalDecision) -> None:
        key = (run_key(decision.workspace_id, decision.run_id), decision.challenge_id)
        with self._lock:
            if key in self._items:
                raise ApprovalConflictError(f"challenge {decision.challenge_id!r} already has a decision")
            self._items[key] = decision
            self._digests.add(decision.token_sha256)

    def is_approval_token(self, digest: str) -> bool:
        with self._lock:
            return digest in self._digests

    def erase_token(self, workspace_id: str, run_id: str, challenge_id: str) -> bool:
        key = (run_key(workspace_id, run_id), challenge_id)
        with self._lock:
            existing = self._items.get(key)
            if existing is None:
                return False
            self._items[key] = existing.model_copy(update={"token": None})
            return True


__all__ = [
    "ApprovalConflictError",
    "ApprovalDecision",
    "ApprovalStore",
    "ApprovalView",
    "Decision",
    "InMemoryApprovalStore",
    "run_key",
    "token_digest",
]
