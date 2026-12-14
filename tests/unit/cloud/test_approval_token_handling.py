"""The relayed token's lifecycle: served to the agent, erased once on chain, never a sign-in."""

from __future__ import annotations

from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest
from httpx import ASGITransport, AsyncClient

from tests.unit.cloud.approval_helpers import (
    OWNER_KEY,
    StubJwksClient,
    build_app,
    challenge_chain,
    human_approval,
    mint_token,
    ndjson,
    session,
)
from vindicara.cloud.approval_guard import APPROVAL_TOKEN_SIGN_IN_DETAIL
from vindicara.cloud.approval_store import token_digest
from vindicara.cloud.signup import VerifiedIdentity

if TYPE_CHECKING:
    from airsdk.types import AgDRRecord

REFUSED = "vindicara.cloud.routes.auth.verify_identity"


@pytest.fixture(autouse=True)
def _local_idp(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("vindicara.cloud.signup._cached_jwks_client", StubJwksClient)


async def _ingest(client: AsyncClient, records: list[AgDRRecord], run_id: str | None = None) -> str:
    run = run_id or records[0].step_id
    resp = await client.post(
        "/v1/capsules/bulk", content=ndjson(records), headers={"X-API-Key": OWNER_KEY, "X-AIR-Run-Id": run}
    )
    assert resp.status_code == 200, resp.text
    return run


async def _approve(client: AsyncClient, run_id: str, records: list[AgDRRecord], token: str) -> None:
    body = {
        "challenge_id": "ch_1",
        "decision": "approve",
        "approved_content_hash": records[-1].content_hash,
        "token": token,
    }
    resp = await client.post(f"/v1/runs/{run_id}/approvals", json=body, headers=session())
    assert resp.status_code == 201, resp.text


@pytest.mark.anyio
async def test_token_is_served_until_on_chain_then_erased_and_gone() -> None:
    app, store = build_app()
    signer, records = challenge_chain()
    token = mint_token()
    poll = "/v1/runs/{}/approvals/ch_1"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        run_id = await _ingest(client, records)
        await _approve(client, run_id, records, token)
        served = await client.get(poll.format(run_id), headers={"X-API-Key": OWNER_KEY})
        relayed = (await client.get(f"/v1/runs/{run_id}", headers=session())).json()["challenges"][0]
        await _ingest(client, [human_approval(signer, "ch_1", "approve")], run_id=run_id)
        gone = await client.get(poll.format(run_id), headers={"X-API-Key": OWNER_KEY})
        again = await client.get(poll.format(run_id), headers={"X-API-Key": OWNER_KEY})
    assert served.status_code == 200
    assert served.json()["token"] == token
    assert served.json()["token_sha256"] == token_digest(token)
    assert relayed["status"] == "relayed"
    assert relayed["decision"] == "approve"
    assert gone.status_code == 410
    assert gone.json()["detail"] == "decision already recorded on the chain"
    assert again.status_code == 410
    stored = store.get("ws_appr", run_id, "ch_1")
    assert stored is not None
    assert stored.token is None
    assert store.is_approval_token(token_digest(token))


@pytest.mark.anyio
async def test_chain_resolved_without_a_relayed_decision_is_also_gone() -> None:
    app, store = build_app()
    signer, records = challenge_chain()
    records.append(human_approval(signer, "ch_1", "deny"))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        run_id = await _ingest(client, records)
        resp = await client.get(f"/v1/runs/{run_id}/approvals/ch_1", headers={"X-API-Key": OWNER_KEY})
    assert resp.status_code == 410
    assert store.for_run("ws_appr", run_id) == []


@pytest.mark.anyio
async def test_exchange_refuses_an_approval_token_before_anything_else() -> None:
    app, _ = build_app()
    _, records = challenge_chain()
    token = mint_token()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        run_id = await _ingest(client, records)
        await _approve(client, run_id, records, token)
        with patch(REFUSED, side_effect=AssertionError("must not verify or provision")) as verify:
            resp = await client.post("/v1/auth/exchange", json={"token": token})
    assert resp.status_code == 401
    assert resp.json()["detail"] == APPROVAL_TOKEN_SIGN_IN_DETAIL
    verify.assert_not_called()
    assert app.state.cloud_identities.get("anything") is None


@pytest.mark.anyio
async def test_exchange_still_accepts_an_ordinary_sign_in_token() -> None:
    app, _ = build_app()
    identity = VerifiedIdentity(issuer="https://tenant.example/", sub="auth0|new", email=None, email_verified=False)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        with patch(REFUSED, return_value=identity):
            resp = await client.post("/v1/auth/exchange", json={"token": mint_token(sub="auth0|new")})
    assert resp.status_code == 201, resp.text


@pytest.mark.anyio
async def test_sso_login_refuses_an_approval_token_before_provisioning() -> None:
    app, _ = build_app()
    _, records = challenge_chain()
    token = mint_token()
    keys_before = len(app.state.cloud_api_keys.for_workspace("ws_appr"))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        run_id = await _ingest(client, records)
        await _approve(client, run_id, records, token)
        refused = await client.post("/v1/sso/login", json={"workspace_id": "ws_appr", "token": token})
        ordinary = await client.post(
            "/v1/sso/login", json={"workspace_id": "ws_appr", "token": mint_token(sub="auth0|other")}
        )
    assert refused.status_code == 401
    assert refused.json()["detail"] == APPROVAL_TOKEN_SIGN_IN_DETAIL
    assert ordinary.status_code == 400  # past the guard: this workspace has no SSO config
    assert len(app.state.cloud_api_keys.for_workspace("ws_appr")) == keys_before
