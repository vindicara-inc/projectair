"""Every install hint points at the AIR package index, not the public one."""

from __future__ import annotations

from airsdk._incident_render import VERIFY_STEPS
from airsdk._install import ANCHORING, INDEX_URL, PQC, pip_install
from airsdk._security_review_content import VERIFY_INSTRUCTIONS


def test_pip_install_uses_the_air_index() -> None:
    assert pip_install() == f"pip install projectair --index-url {INDEX_URL}"
    assert pip_install(upgrade=True) == f"pip install --upgrade projectair --index-url {INDEX_URL}"
    assert pip_install(PQC) == f"pip install 'projectair[pqc]' --index-url {INDEX_URL}"
    assert pip_install(ANCHORING) == f"pip install 'projectair[anchoring]' --index-url {INDEX_URL}"


def test_index_is_packages_vindicara_io() -> None:
    assert INDEX_URL == "https://packages.vindicara.io/simple/"


def test_auditor_instructions_install_from_the_air_index() -> None:
    assert f"--index-url {INDEX_URL}" in VERIFY_STEPS
    assert f"--index-url {INDEX_URL}" in VERIFY_INSTRUCTIONS
