"""Approval relay routes: a human decides in the console, the agent picks it up.

- ``POST /v1/runs/{run_id}/approvals``                 a signed-in human approves
                                                        or denies one challenge
- ``GET  /v1/runs/{run_id}/approvals/{challenge_id}``  what the agent polls; 410
                                                        once the chain records it

AIR Cloud is a relay, never a signer. The POST stores the decision and the
fresh identity-provider token behind it; the agent fetches both, re-verifies
the token against the identity provider, and signs the HUMAN_APPROVAL with its
own chain key. Every check fails closed, in this order:

1. session token only (an approval is a human act, not a machine credential)
   and a role with ``approve_actions``, else 403
2. the run exists and is scoped to the caller, else 404
3. the run's records carry the challenge, else 404; the approved content hash
   matches the halted record, else 409
4. neither the chain nor this store already holds a decision, else 409
5. the token verifies against the service identity provider, else 401; its
   subject is the signed-in subject, else 403; it was issued within the last
   ``APPROVAL_MAX_TOKEN_AGE_SECONDS``, else 401
"""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from vindicara.cloud.approval_store import (
    ApprovalConflictError,
    ApprovalDecision,
    ApprovalView,
    Decision,
    token_digest,
)
from vindicara.cloud.challenges import chain_resolution, find_challenge
from vindicara.cloud.middleware import AUTH_KIND_SESSION
from vindicara.cloud.roles import Capability, require
from vindicara.cloud.routes.runs import run_or_404, run_records
from vindicara.cloud.signup import ServiceOidc, VerifiedIdentity, verify_identity
from vindicara.cloud.sso import SsoVerificationError

if TYPE_CHECKING:
    from vindicara.cloud.approval_store import ApprovalStore

_log = logging.getLogger(__name__)

router = APIRouter(tags=["approvals"])

APPROVAL_MAX_TOKEN_AGE_SECONDS = 300


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    challenge_id: str = Field(min_length=1)
    decision: Decision
    approved_content_hash: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    token: str = Field(min_length=1)


def _require_human(request: Request) -> str:
    """The signed-in subject; 403 for anything but a console session token."""
    if getattr(request.state, "auth_kind", None) != AUTH_KIND_SESSION:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="an approval needs a signed-in human (session token), not an API key",
        )
    sub = getattr(request.state, "session_sub", None)
    if not isinstance(sub, str) or not sub:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="session carries no subject")
    return sub


def _conflict(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=detail)


def _verify_fresh_token(request: Request, token: str, session_sub: str) -> VerifiedIdentity:
    oidc: ServiceOidc | None = getattr(request.app.state, "service_oidc", None)
    if oidc is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="approvals are not configured: no service identity provider (AIR_CLOUD_OIDC_ISSUER / _AUDIENCE)",
        )
    try:
        identity = verify_identity(token, oidc)
    except SsoVerificationError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    if identity.sub != session_sub:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="the approval token belongs to a different identity"
        )
    if identity.issued_at is None or time.time() - identity.issued_at > APPROVAL_MAX_TOKEN_AGE_SECONDS:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="approval needs a fresh sign-in")
    return identity


@router.post(
    "/v1/runs/{run_id}/approvals",
    response_model=ApprovalView,
    status_code=status.HTTP_201_CREATED,
    summary="Approve or deny one halted action, with a fresh sign-in.",
)
async def submit_approval(request: Request, run_id: str, payload: ApprovalRequest) -> ApprovalView:
    session_sub = _require_human(request)
    require(request, Capability.APPROVE_ACTIONS)
    summary = run_or_404(request, run_id)
    records = run_records(request, summary)
    challenge = find_challenge(records, payload.challenge_id)
    if challenge is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"challenge {payload.challenge_id!r} not found in run {run_id!r}",
        )
    approved_hash = payload.approved_content_hash.lower()
    if challenge.content_hash != approved_hash:
        raise _conflict("approved_content_hash does not match the halted action; reload the run")
    store: ApprovalStore = request.app.state.approval_store
    if chain_resolution(records, payload.challenge_id) is not None:
        raise _conflict(f"challenge {payload.challenge_id!r} is already resolved on the chain")
    if store.get(summary.workspace_id, summary.run_id, payload.challenge_id) is not None:
        raise _conflict(f"challenge {payload.challenge_id!r} already has a decision")
    identity = _verify_fresh_token(request, payload.token, session_sub)
    decision = ApprovalDecision(
        workspace_id=summary.workspace_id,
        run_id=summary.run_id,
        challenge_id=payload.challenge_id,
        decision=payload.decision,
        approved_content_hash=approved_hash,
        approver_sub=identity.sub,
        approver_email=identity.email,
        submitted_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        token=payload.token,
        token_sha256=token_digest(payload.token),
    )
    try:
        store.put_new(decision)
    except ApprovalConflictError as exc:
        raise _conflict(str(exc)) from exc
    _log.info(
        "air_cloud.approvals.submitted",
        extra={"workspace_id": summary.workspace_id, "run_id": run_id, "decision": payload.decision},
    )
    return decision.view()


@router.get(
    "/v1/runs/{run_id}/approvals/{challenge_id}",
    response_model=ApprovalDecision,
    summary="The relayed decision for one challenge, token included; 404 until a human decides.",
)
async def get_approval(request: Request, run_id: str, challenge_id: str) -> ApprovalDecision:
    """What the agent polls. Once the chain carries the decision the token has
    done its job: the stored copy is erased (its digest stays, so sign-in still
    refuses it) and the route answers 410 instead of serving it again."""
    require(request, Capability.READ_CAPSULES)
    summary = run_or_404(request, run_id)
    store: ApprovalStore = request.app.state.approval_store
    if chain_resolution(run_records(request, summary), challenge_id) is not None:
        if store.erase_token(summary.workspace_id, summary.run_id, challenge_id):
            _log.info(
                "air_cloud.approvals.token_erased", extra={"workspace_id": summary.workspace_id, "run_id": run_id}
            )
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="decision already recorded on the chain")
    decision = store.get(summary.workspace_id, summary.run_id, challenge_id)
    if decision is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"no decision yet for challenge {challenge_id!r}"
        )
    return decision


__all__ = ["APPROVAL_MAX_TOKEN_AGE_SECONDS", "ApprovalRequest", "router"]
