"""The agent's poll and the run page's challenge statuses, through the HTTP routes."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from httpx import ASGITransport, AsyncClient

from tests.unit.cloud.approval_helpers import (
    OWNER_KEY,
    StubJwksClient,
    build_app,
    challenge_chain,
    human_approval,
    ndjson,
    session,
)

if TYPE_CHECKING:
    from airsdk.types import AgDRRecord


@pytest.fixture(autouse=True)
def _local_idp(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("vindicara.cloud.signup._cached_jwks_client", StubJwksClient)


async def _ingest(client: AsyncClient, records: list[AgDRRecord]) -> str:
    resp = await client.post(
        "/v1/capsules/bulk",
        content=ndjson(records),
        headers={"X-API-Key": OWNER_KEY, "X-AIR-Run-Id": records[0].step_id},
    )
    assert resp.status_code == 200, resp.text
    return records[0].step_id


@pytest.mark.anyio
async def test_poll_is_404_until_a_human_decides() -> None:
    app, _ = build_app()
    _, records = challenge_chain()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        run_id = await _ingest(client, records)
        resp = await client.get(f"/v1/runs/{run_id}/approvals/ch_1", headers={"X-API-Key": OWNER_KEY})
        unknown_run = await client.get("/v1/runs/deadbeef00/approvals/ch_1", headers={"X-API-Key": OWNER_KEY})
    assert resp.status_code == 404
    assert "no decision yet" in resp.json()["detail"]
    assert unknown_run.status_code == 404


@pytest.mark.anyio
@pytest.mark.parametrize(("decision", "status"), [("approve", "approved"), ("deny", "denied")])
async def test_run_detail_shows_the_on_chain_decision(decision: str, status: str) -> None:
    app, _ = build_app()
    signer, records = challenge_chain()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        run_id = await _ingest(client, records)
        pending = (await client.get(f"/v1/runs/{run_id}", headers=session())).json()["challenges"]
        resolution = human_approval(signer, "ch_1", decision)
        await client.post(
            "/v1/capsules/bulk", content=ndjson([resolution]), headers={"X-API-Key": OWNER_KEY, "X-AIR-Run-Id": run_id}
        )
        resolved = (await client.get(f"/v1/runs/{run_id}", headers=session())).json()["challenges"]
    assert [c["status"] for c in pending] == ["pending"]
    assert pending[0]["step_index"] == 2
    assert pending[0]["tool_name"] == "issue_refund"
    assert pending[0]["tool_args"] == {"order": "1182", "amount": 940}
    assert pending[0]["blocked_reason"] == "refunds over $500 need a human"
    assert pending[0]["content_hash"] == records[2].content_hash
    assert pending[0]["decided_by"] is None
    assert pending[0]["decision"] is None
    assert resolved[0]["status"] == status
    assert resolved[0]["decision"] == decision
    assert resolved[0]["decided_by"] == "op@acme.io"
    assert resolved[0]["decided_at"] == resolution.timestamp
