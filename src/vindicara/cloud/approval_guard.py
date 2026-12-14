"""Sign-in routes refuse a token that was relayed as an approval.

An approval carries the approver's fresh identity-provider access token so the
agent can re-verify it. That token is also a valid sign-in credential for the
same audience, so anyone who could read it from the relay could trade it for a
session as the approver. Every route that accepts a raw identity-provider token
as a credential calls ``refuse_approval_token`` first, before verification and
before any provisioning side effect.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from fastapi import HTTPException, Request, status

from vindicara.cloud.approval_store import token_digest

if TYPE_CHECKING:
    from vindicara.cloud.approval_store import ApprovalStore

_log = logging.getLogger(__name__)

APPROVAL_TOKEN_SIGN_IN_DETAIL = "this token was issued for an approval and cannot be used to sign in"  # noqa: S105 - error text


def refuse_approval_token(request: Request, token: str) -> None:
    """401 when ``token`` (by SHA-256) was ever submitted as an approval."""
    store: ApprovalStore = request.app.state.approval_store
    if store.is_approval_token(token_digest(token)):
        _log.warning("air_cloud.sign_in.approval_token_refused", extra={"path": request.url.path})
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=APPROVAL_TOKEN_SIGN_IN_DETAIL)


__all__ = ["APPROVAL_TOKEN_SIGN_IN_DETAIL", "refuse_approval_token"]
