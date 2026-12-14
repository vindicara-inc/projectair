"""Shared fixtures for the approval relay tests: a local IdP, chains with challenges, an app."""

from __future__ import annotations

import os
import time
from typing import TYPE_CHECKING

import jwt
from airsdk.agdr import Signer
from airsdk.types import AgDRPayload, AgDRRecord, HumanApproval, StepKind
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, generate_private_key
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

if TYPE_CHECKING:
    from fastapi import FastAPI

os.environ.setdefault("VINDICARA_SESSION_SECRET", "test_secret_for_unit_tests_only_0000")

from vindicara.cloud.approval_store import InMemoryApprovalStore
from vindicara.cloud.factory import create_air_cloud_app
from vindicara.cloud.session_token import SessionClaims, create_session_token
from vindicara.cloud.signup import ServiceOidc
from vindicara.cloud.workspace import ApiKey, InMemoryApiKeyStore, InMemoryWorkspaceStore, Workspace

ISSUER = "https://tenant.example/"
AUDIENCE = "https://api.vindicara.io"
CLIENT_ID = "spa-client"
OIDC = ServiceOidc(issuer=ISSUER, audience=AUDIENCE, client_ids=frozenset({CLIENT_ID}))
WORKSPACE = "ws_appr"
OWNER_KEY = "air_" + "o" * 32
MEMBER_KEY = "air_" + "m" * 32
APPROVER_SUB = "auth0|approver"

_PRIVATE_KEY = generate_private_key(public_exponent=65537, key_size=2048)
_PRIVATE_PEM = _PRIVATE_KEY.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
_OTHER_KEY = generate_private_key(public_exponent=65537, key_size=2048)
_OTHER_PEM = _OTHER_KEY.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())


class _SigningKey:
    def __init__(self, key: RSAPublicKey) -> None:
        self.key = key


class StubJwksClient:
    """Stands in for PyJWKClient: every token resolves to the test IdP's public key."""

    def __init__(self, _uri: str) -> None:
        pass

    def get_signing_key_from_jwt(self, _token: str) -> _SigningKey:
        return _SigningKey(_PRIVATE_KEY.public_key())


def mint_token(
    *,
    sub: str = APPROVER_SUB,
    age_seconds: int = 5,
    audience: str = AUDIENCE,
    email: str | None = "approver@acme.io",
    foreign_key: bool = False,
    with_iat: bool = True,
) -> str:
    now = int(time.time())
    claims: dict[str, object] = {"iss": ISSUER, "aud": audience, "sub": sub, "exp": now + 600, "azp": CLIENT_ID}
    if with_iat:
        claims["iat"] = now - age_seconds
    if email is not None:
        claims["https://vindicara.io/email"] = email
        claims["https://vindicara.io/email_verified"] = True
    return jwt.encode(claims, _OTHER_PEM if foreign_key else _PRIVATE_PEM, algorithm="RS256")


def challenge_chain(*, challenge_id: str = "ch_1", hard_block: bool = False) -> tuple[Signer, list[AgDRRecord]]:
    """A run that halted on a step-up rule: llm_start, llm_end, the blocked tool_start."""
    signer = Signer.generate()
    records = [
        signer.sign(StepKind.LLM_START, AgDRPayload(prompt="Refund order 1182", user_intent="refund")),
        signer.sign(StepKind.LLM_END, AgDRPayload(response="Issuing the refund.")),
        signer.sign(
            StepKind.TOOL_START,
            AgDRPayload(
                tool_name="issue_refund",
                tool_args={"order": "1182", "amount": 940},
                blocked=True,
                blocked_reason="refunds over $500 need a human",
                challenge_id=None if hard_block else challenge_id,
            ),
        ),
    ]
    return signer, records


def human_approval(signer: Signer, challenge_id: str, decision: str, *, email: str | None = "op@acme.io") -> AgDRRecord:
    approval = HumanApproval(
        challenge_id=challenge_id,
        decision=decision,
        approver_sub="auth0|operator",
        approver_email=email,
        issuer=ISSUER,
        audience=AUDIENCE,
        issued_at=1,
        expires_at=2,
        signed_token="header.payload.signature",
    )
    return signer.sign(StepKind.HUMAN_APPROVAL, AgDRPayload(challenge_id=challenge_id, human_approval=approval))


def build_app(*, oidc: ServiceOidc | None = OIDC) -> tuple[FastAPI, InMemoryApprovalStore]:
    ws_store, key_store = InMemoryWorkspaceStore(), InMemoryApiKeyStore()
    ws_store.create(Workspace(workspace_id=WORKSPACE, name="Approvals", owner_email="o@acme.io"))
    key_store.issue(ApiKey(key_id="k_owner", workspace_id=WORKSPACE, key=OWNER_KEY, role="owner"))
    key_store.issue(ApiKey(key_id="k_member", workspace_id=WORKSPACE, key=MEMBER_KEY, role="member"))
    approvals = InMemoryApprovalStore()
    app = create_air_cloud_app(
        workspace_store=ws_store,
        api_key_store=key_store,
        approval_store=approvals,
        service_oidc=oidc,
        console_url="http://c/flightdeck",
    )
    return app, approvals


def session(*, role: str = "owner", sub: str = APPROVER_SUB, key_id: str = "k_owner") -> dict[str, str]:
    token = create_session_token(SessionClaims(workspace_id=WORKSPACE, role=role, sub=sub, key_id=key_id))
    return {"Authorization": f"Bearer {token}"}


def ndjson(records: list[AgDRRecord]) -> str:
    return "\n".join(r.model_dump_json(exclude_none=True) for r in records)
