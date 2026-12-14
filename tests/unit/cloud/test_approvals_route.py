"""Approval relay routes: every fail-closed branch, the agent's poll, and the run page's challenges."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from httpx import ASGITransport, AsyncClient, Response

from tests.unit.cloud.approval_helpers import (
    APPROVER_SUB,
    MEMBER_KEY,
    OWNER_KEY,
    StubJwksClient,
    build_app,
    challenge_chain,
    human_approval,
    mint_token,
    ndjson,
    session,
)
from vindicara.cloud.approval_store import ApprovalConflictError, ApprovalDecision, InMemoryApprovalStore

if TYPE_CHECKING:
    from airsdk.types import AgDRRecord
    from fastapi import FastAPI


@pytest.fixture(autouse=True)
def _local_idp(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("vindicara.cloud.signup._cached_jwks_client", StubJwksClient)


async def _ingest(client: AsyncClient, records: list[AgDRRecord], key: str = OWNER_KEY) -> str:
    resp = await client.post(
        "/v1/capsules/bulk", content=ndjson(records), headers={"X-API-Key": key, "X-AIR-Run-Id": records[0].step_id}
    )
    assert resp.status_code == 200, resp.text
    return records[0].step_id


def _body(records: list[AgDRRecord], **overrides: str) -> dict[str, str]:
    body = {
        "challenge_id": "ch_1",
        "decision": "approve",
        "approved_content_hash": records[-1].content_hash,
        "token": mint_token(),
    }
    body.update(overrides)
    return body


async def _post(
    app: FastAPI, records: list[AgDRRecord], headers: dict[str, str] | None = None, **body: str
) -> Response:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        run_id = await _ingest(client, records)
        return await client.post(
            f"/v1/runs/{run_id}/approvals", json=_body(records, **body), headers=headers or session()
        )


@pytest.mark.anyio
async def test_approve_relays_to_the_polling_agent_and_never_echoes_the_token() -> None:
    app, _ = build_app()
    _, records = challenge_chain()
    token = mint_token()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        run_id = await _ingest(client, records)
        resp = await client.post(f"/v1/runs/{run_id}/approvals", json=_body(records, token=token), headers=session())
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert "token" not in body
        assert body["workspace_id"] == "ws_appr"
        assert body["run_id"] == run_id
        assert body["challenge_id"] == "ch_1"
        assert body["decision"] == "approve"
        assert body["approved_content_hash"] == records[-1].content_hash
        assert body["approver_sub"] == APPROVER_SUB
        assert body["approver_email"] == "approver@acme.io"
        assert body["submitted_at"].endswith("Z")

        polled = await client.get(f"/v1/runs/{run_id}/approvals/ch_1", headers={"X-API-Key": OWNER_KEY})
        assert polled.status_code == 200
        assert polled.json()["token"] == token
        assert polled.json()["decision"] == "approve"

        detail = await client.get(f"/v1/runs/{run_id}", headers=session())
        [challenge] = detail.json()["challenges"]
        assert challenge["status"] == "relayed"
        assert challenge["decided_by"] == "approver@acme.io"
        assert challenge["decided_at"] == body["submitted_at"]


@pytest.mark.anyio
async def test_deny_is_stored_as_deny_and_uppercase_hash_is_normalized() -> None:
    app, store = build_app()
    _, records = challenge_chain()
    resp = await _post(app, records, decision="deny", approved_content_hash=records[-1].content_hash.upper())
    assert resp.status_code == 201, resp.text
    [stored] = store.for_run("ws_appr", records[0].step_id)
    assert stored.decision == "deny"
    assert stored.approved_content_hash == records[-1].content_hash


@pytest.mark.anyio
async def test_api_key_cannot_approve() -> None:
    app, store = build_app()
    _, records = challenge_chain()
    resp = await _post(app, records, headers={"X-API-Key": OWNER_KEY})
    assert resp.status_code == 403
    assert "session token" in resp.json()["detail"]
    assert store.for_run("ws_appr", records[0].step_id) == []


@pytest.mark.anyio
async def test_viewer_cannot_approve() -> None:
    app, _ = build_app()
    _, records = challenge_chain()
    resp = await _post(app, records, headers=session(role="viewer"))
    assert resp.status_code == 403
    assert "approve_actions" in resp.json()["detail"]


@pytest.mark.anyio
async def test_unknown_run_is_404() -> None:
    app, _ = build_app()
    _, records = challenge_chain()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.post("/v1/runs/deadbeef00/approvals", json=_body(records), headers=session())
    assert resp.status_code == 404


@pytest.mark.anyio
async def test_member_session_is_scoped_to_runs_its_key_ingested() -> None:
    app, _ = build_app()
    _, owner_records = challenge_chain()
    _, member_records = challenge_chain()
    member = session(role="member", key_id="k_member")
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        owner_run = await _ingest(client, owner_records)
        member_run = await _ingest(client, member_records, key=MEMBER_KEY)
        foreign = await client.post(f"/v1/runs/{owner_run}/approvals", json=_body(owner_records), headers=member)
        own = await client.post(f"/v1/runs/{member_run}/approvals", json=_body(member_records), headers=member)
        poll = await client.get(f"/v1/runs/{owner_run}/approvals/ch_1", headers={"X-API-Key": MEMBER_KEY})
    assert foreign.status_code == 404
    assert own.status_code == 201, own.text
    assert poll.status_code == 404


@pytest.mark.anyio
async def test_unknown_challenge_and_hard_block_are_404() -> None:
    app, _ = build_app()
    _, records = challenge_chain()
    assert (await _post(app, records, challenge_id="ch_nope")).status_code == 404
    _, hard = challenge_chain(hard_block=True)
    resp = await _post(app, hard)
    assert resp.status_code == 404
    assert "not found" in resp.json()["detail"]


@pytest.mark.anyio
async def test_hash_mismatch_is_409_before_the_token_is_checked() -> None:
    app, _ = build_app()
    _, records = challenge_chain()
    resp = await _post(app, records, approved_content_hash="0" * 64, token=mint_token(age_seconds=3600))
    assert resp.status_code == 409
    assert "does not match" in resp.json()["detail"]


@pytest.mark.anyio
async def test_challenge_already_resolved_on_chain_is_409() -> None:
    app, _ = build_app()
    signer, records = challenge_chain()
    records.append(human_approval(signer, "ch_1", "approve"))
    resp = await _post(app, records, approved_content_hash=records[2].content_hash)
    assert resp.status_code == 409
    assert "resolved on the chain" in resp.json()["detail"]


@pytest.mark.anyio
async def test_second_decision_is_409_and_the_first_stands() -> None:
    app, store = build_app()
    _, records = challenge_chain()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        run_id = await _ingest(client, records)
        first = await client.post(f"/v1/runs/{run_id}/approvals", json=_body(records), headers=session())
        second = await client.post(
            f"/v1/runs/{run_id}/approvals", json=_body(records, decision="deny"), headers=session()
        )
    assert first.status_code == 201
    assert second.status_code == 409
    assert "already has a decision" in second.json()["detail"]
    stored = store.get("ws_appr", run_id, "ch_1")
    assert stored is not None
    assert stored.decision == "approve"


class _RacingStore(InMemoryApprovalStore):
    """Another request wins between the pre-check and the conditional put."""

    def put_new(self, decision: ApprovalDecision) -> None:
        raise ApprovalConflictError(f"challenge {decision.challenge_id!r} already has a decision")


@pytest.mark.anyio
async def test_conditional_put_conflict_is_409() -> None:
    app, _ = build_app()
    app.state.approval_store = _RacingStore()
    _, records = challenge_chain()
    assert (await _post(app, records)).status_code == 409


@pytest.mark.anyio
@pytest.mark.parametrize(
    "token",
    [
        pytest.param(lambda: mint_token(foreign_key=True), id="bad-signature"),
        pytest.param(lambda: mint_token(audience="https://elsewhere"), id="wrong-audience"),
        pytest.param(lambda: "not-a-jwt", id="garbage"),
    ],
)
async def test_unverifiable_token_is_401(token: object) -> None:
    app, store = build_app()
    _, records = challenge_chain()
    assert callable(token)
    resp = await _post(app, records, token=token())
    assert resp.status_code == 401
    assert store.for_run("ws_appr", records[0].step_id) == []


@pytest.mark.anyio
async def test_token_for_another_identity_is_403() -> None:
    app, _ = build_app()
    _, records = challenge_chain()
    resp = await _post(app, records, token=mint_token(sub="auth0|someone-else"))
    assert resp.status_code == 403
    assert "different identity" in resp.json()["detail"]


@pytest.mark.anyio
@pytest.mark.parametrize("token_kwargs", [{"age_seconds": 301}, {"with_iat": False}], ids=["stale", "no-iat"])
async def test_stale_or_undated_token_needs_a_fresh_sign_in(token_kwargs: dict[str, int | bool]) -> None:
    app, _ = build_app()
    _, records = challenge_chain()
    age = int(token_kwargs.get("age_seconds", 5))
    resp = await _post(
        app, records, token=mint_token(age_seconds=age, with_iat=bool(token_kwargs.get("with_iat", True)))
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "approval needs a fresh sign-in"


@pytest.mark.anyio
async def test_no_service_identity_provider_is_503() -> None:
    app, _ = build_app(oidc=None)
    _, records = challenge_chain()
    assert (await _post(app, records)).status_code == 503


@pytest.mark.anyio
async def test_malformed_body_is_422() -> None:
    app, _ = build_app()
    _, records = challenge_chain()
    assert (await _post(app, records, approved_content_hash="abc")).status_code == 422
    assert (await _post(app, records, decision="maybe")).status_code == 422
    assert (await _post(app, records, extra="nope")).status_code == 422


@pytest.mark.anyio
async def test_session_without_a_subject_cannot_approve() -> None:
    app, _ = build_app()
    _, records = challenge_chain()
    resp = await _post(app, records, headers=session(sub=""))
    assert resp.status_code == 403
    assert resp.json()["detail"] == "session carries no subject"
