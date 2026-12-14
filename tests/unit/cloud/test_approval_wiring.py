"""Factory wiring for the approval store, the new capability, and the middleware's auth kind."""

from __future__ import annotations

import os

import pytest
from moto import mock_aws

os.environ.setdefault("VINDICARA_SESSION_SECRET", "test_secret_for_unit_tests_only_0000")

from vindicara.cloud.approval_store import InMemoryApprovalStore
from vindicara.cloud.ddb_approval_store import DDBApprovalStore
from vindicara.cloud.factory import create_air_cloud_app
from vindicara.cloud.roles import Capability, allows

_TABLES = {
    "AIR_CLOUD_CAPSULES_TABLE": "caps",
    "AIR_CLOUD_WORKSPACES_TABLE": "ws",
    "AIR_CLOUD_API_KEYS_TABLE": "keys",
}


@pytest.fixture
def ddb_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "us-west-2",
        **_TABLES,
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("AIR_CLOUD_APPROVALS_TABLE", raising=False)


@mock_aws
def test_factory_wires_ddb_approval_store_from_env(ddb_env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIR_CLOUD_APPROVALS_TABLE", "air-cloud-approvals")
    app = create_air_cloud_app()
    assert isinstance(app.state.approval_store, DDBApprovalStore)


@mock_aws
def test_factory_falls_back_to_memory_without_the_table(ddb_env: None, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING", logger="vindicara.cloud.factory"):
        app = create_air_cloud_app()
    assert isinstance(app.state.approval_store, InMemoryApprovalStore)
    assert any("AIR_CLOUD_APPROVALS_TABLE unset" in r.getMessage() for r in caplog.records)


def test_explicit_store_wins_and_default_is_memory() -> None:
    explicit = InMemoryApprovalStore()
    assert create_air_cloud_app(approval_store=explicit).state.approval_store is explicit
    assert isinstance(create_air_cloud_app().state.approval_store, InMemoryApprovalStore)


def test_approve_actions_excludes_viewers() -> None:
    assert [allows(r, Capability.APPROVE_ACTIONS) for r in ("owner", "admin", "member", "viewer")] == [
        True,
        True,
        True,
        False,
    ]
