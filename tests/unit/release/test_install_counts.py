"""Tests for the install report and for what the download log may contain."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from urllib.parse import quote

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "release" / "install_counts.py"
_spec = importlib.util.spec_from_file_location("install_counts", SCRIPT)
assert _spec is not None
assert _spec.loader is not None
install_counts = importlib.util.module_from_spec(_spec)
sys.modules["install_counts"] = install_counts
_spec.loader.exec_module(install_counts)

WHEEL = "/files/projectair/projectair-1.5.0-py3-none-any.whl"
PIP = 'pip/26.2 {"ci":null,"installer":{"name":"pip"}}'
PIP_CI = 'pip/26.2 {"ci":true,"installer":{"name":"pip"}}'


def _record(path: str = WHEEL, agent: str = PIP, status: str = "200", method: str = "GET") -> dict[str, str]:
    return {
        "cs-method": method,
        "cs-uri-stem": path,
        "sc-status": status,
        "cs(User-Agent)": quote(agent),
        "c-country": "US",
    }


def test_counts_wheels_and_sdists_and_separates_ci() -> None:
    counts = install_counts.tally(
        [
            _record(),
            _record(path="/files/projectair/projectair-1.4.0.tar.gz", agent="uv/0.9.1"),
            _record(agent=PIP_CI),
        ]
    )
    assert counts.unmarked == 2
    assert counts.ci == 1
    assert counts.versions == {"1.5.0": 1, "1.4.0": 1}
    assert counts.installers == {"pip": 1, "uv": 1}


@pytest.mark.parametrize(
    "record",
    [
        _record(path="/simple/projectair/"),
        _record(path=WHEEL + ".sigstore.json"),
        _record(agent="Mozilla/5.0"),
        _record(agent="bandersnatch/6.0"),
        _record(status="206"),
        _record(status="404"),
        _record(method="HEAD"),
    ],
)
def test_ignores_requests_that_are_not_installs(record: dict[str, str]) -> None:
    counts = install_counts.tally([record])
    assert counts.unmarked == 0
    assert counts.ci == 0


def test_malformed_agent_metadata_counts_as_unmarked() -> None:
    assert install_counts.tally([_record(agent="pip/26.2 {broken")]).unmarked == 1


def test_log_never_carries_identifying_fields() -> None:
    pytest.importorskip("aws_cdk")
    from vindicara.infra.stacks.package_download_logs import LOG_GROUP, RECORD_FIELDS

    identifying = {"c-ip", "x-forwarded-for", "c-port", "cs(Cookie)", "cs(Referer)", "cs-uri-query"}
    assert identifying.isdisjoint(RECORD_FIELDS)
    assert install_counts.LOG_GROUP == LOG_GROUP
