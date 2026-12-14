"""Approval stores: one decision per challenge, in memory and in DynamoDB (moto)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws
from pydantic import ValidationError

from vindicara.cloud.approval_store import (
    ApprovalConflictError,
    ApprovalDecision,
    InMemoryApprovalStore,
    run_key,
    token_digest,
)
from vindicara.cloud.ddb_approval_store import GSI_BY_TOKEN_SHA256, DDBApprovalStore

if TYPE_CHECKING:
    from collections.abc import Iterator

    from mypy_boto3_dynamodb.service_resource import Table

    from vindicara.cloud.approval_store import ApprovalStore

TABLE = "air-cloud-approvals"


TOKEN = "eyJ.fresh.token"


def _decision(
    challenge_id: str = "ch_1", *, run_id: str = "run_1", decision: str = "approve", token: str = TOKEN
) -> ApprovalDecision:
    return ApprovalDecision.model_validate(
        {
            "workspace_id": "ws_1",
            "run_id": run_id,
            "challenge_id": challenge_id,
            "decision": decision,
            "approved_content_hash": "a" * 64,
            "approver_sub": "auth0|a",
            "approver_email": "a@acme.io",
            "submitted_at": "2026-10-19T00:00:00Z",
            "token": token,
            "token_sha256": token_digest(token),
        }
    )


def _create_table() -> Table:
    ddb = boto3.resource("dynamodb", region_name="us-west-2")
    table = ddb.create_table(
        TableName=TABLE,
        KeySchema=[
            {"AttributeName": "run_key", "KeyType": "HASH"},
            {"AttributeName": "challenge_id", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "run_key", "AttributeType": "S"},
            {"AttributeName": "challenge_id", "AttributeType": "S"},
            {"AttributeName": "token_sha256", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[
            {
                "IndexName": GSI_BY_TOKEN_SHA256,
                "KeySchema": [{"AttributeName": "token_sha256", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "KEYS_ONLY"},
            }
        ],
        BillingMode="PAY_PER_REQUEST",
    )
    table.wait_until_exists()
    return table


@pytest.fixture
def aws_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "us-west-2",
    }.items():
        monkeypatch.setenv(name, value)
    with mock_aws():
        yield


@pytest.fixture(params=["memory", "ddb"])
def store(request: pytest.FixtureRequest, aws_env: None) -> ApprovalStore:
    if request.param == "memory":
        return InMemoryApprovalStore()
    return DDBApprovalStore(_create_table())


def test_put_get_and_for_run(store: ApprovalStore) -> None:
    assert store.get("ws_1", "run_1", "ch_1") is None
    store.put_new(_decision("ch_1"))
    store.put_new(_decision("ch_2", decision="deny"))
    store.put_new(_decision("ch_1", run_id="run_2"))
    got = store.get("ws_1", "run_1", "ch_1")
    assert got == _decision("ch_1")
    assert sorted(d.challenge_id for d in store.for_run("ws_1", "run_1")) == ["ch_1", "ch_2"]
    assert store.for_run("ws_1", "run_9") == []
    assert store.for_run("ws_other", "run_1") == []


def test_second_decision_never_overwrites_the_first(store: ApprovalStore) -> None:
    store.put_new(_decision())
    with pytest.raises(ApprovalConflictError, match="already has a decision"):
        store.put_new(_decision(decision="deny"))
    stored = store.get("ws_1", "run_1", "ch_1")
    assert stored is not None
    assert stored.decision == "approve"


def test_approval_tokens_are_known_by_digest_even_after_erase(store: ApprovalStore) -> None:
    assert not store.is_approval_token(token_digest(TOKEN))
    store.put_new(_decision())
    assert store.is_approval_token(token_digest(TOKEN))
    assert not store.is_approval_token(token_digest("some-other-token"))
    assert store.erase_token("ws_1", "run_1", "ch_1") is True
    erased = store.get("ws_1", "run_1", "ch_1")
    assert erased is not None
    assert erased.token is None
    assert erased.token_sha256 == token_digest(TOKEN)
    assert store.is_approval_token(token_digest(TOKEN))
    assert [d.token for d in store.for_run("ws_1", "run_1")] == [None]


def test_erasing_a_missing_decision_creates_nothing(store: ApprovalStore) -> None:
    assert store.erase_token("ws_1", "run_1", "ch_missing") is False
    assert store.get("ws_1", "run_1", "ch_missing") is None


def test_view_drops_the_token_and_its_digest() -> None:
    view = _decision().view().model_dump()
    assert "token" not in view
    assert "token_sha256" not in view
    assert view["challenge_id"] == "ch_1"


def test_digest_must_match_the_token() -> None:
    with pytest.raises(ValidationError, match="does not match"):
        ApprovalDecision.model_validate({**_decision().model_dump(), "token_sha256": token_digest("other")})
    with pytest.raises(ValidationError):
        ApprovalDecision.model_validate({**_decision().model_dump(), "token_sha256": "not-hex"})


def test_ddb_row_layout(aws_env: None) -> None:
    table = _create_table()
    DDBApprovalStore(table).put_new(_decision())
    item = table.get_item(Key={"run_key": run_key("ws_1", "run_1"), "challenge_id": "ch_1"})["Item"]
    assert item["run_key"] == "ws_1#run_1"
    assert item["decision"] == "approve"
    assert item["submitted_at"] == "2026-10-19T00:00:00Z"
    assert item["token"] == TOKEN
    assert item["token_sha256"] == token_digest(TOKEN)
    assert "eyJ" not in str(item["decision_json"])


def test_ddb_for_run_follows_pagination(aws_env: None) -> None:
    table = _create_table()
    store = DDBApprovalStore(table)
    big_token = "x" * 300_000  # three rows exceed one 1 MB query page
    for index in range(5):
        store.put_new(_decision(f"ch_{index}", token=big_token + str(index)))
    assert len(store.for_run("ws_1", "run_1")) == 5


def _throttled(operation: str) -> ClientError:
    return ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "slow down"}}, operation)


class _FailingTable:
    def put_item(self, **_: object) -> None:
        raise _throttled("PutItem")

    def update_item(self, **_: object) -> None:
        raise _throttled("UpdateItem")


def test_ddb_other_errors_propagate() -> None:
    store = DDBApprovalStore(_FailingTable())  # type: ignore[arg-type]
    with pytest.raises(ClientError, match="slow down"):
        store.put_new(_decision())
    with pytest.raises(ClientError, match="slow down"):
        store.erase_token("ws_1", "run_1", "ch_1")
