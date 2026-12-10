"""Tests for the package index builder and the one-time PyPI history import."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from types import ModuleType

RELEASE_DIR = Path(__file__).resolve().parents[3] / "scripts" / "release"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, RELEASE_DIR / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


simple_index = _load("simple_index")
import_history = _load("import_history")

METADATA = "Metadata-Version: 2.3\nName: projectair\nVersion: {v}\nRequires-Python: >=3.10\n\n"


def _wheel(directory: Path, version: str) -> Path:
    path = directory / f"projectair-{version}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as wheel:
        wheel.writestr(f"projectair-{version}.dist-info/METADATA", METADATA.format(v=version))
        wheel.writestr("airsdk/__init__.py", "")
    return path


def _sdist(directory: Path, version: str) -> Path:
    path = directory / f"projectair-{version}.tar.gz"
    data = METADATA.format(v=version).encode()
    with tarfile.open(path, "w:gz") as sdist:
        info = tarfile.TarInfo(f"projectair-{version}/PKG-INFO")
        info.size = len(data)
        sdist.addfile(info, io.BytesIO(data))
    return path


@pytest.fixture
def files_tree(tmp_path: Path) -> Path:
    project = tmp_path / "files" / "projectair"
    project.mkdir(parents=True)
    _wheel(project, "1.4.0")
    _sdist(project, "1.4.0")
    (project / "projectair-1.4.0-py3-none-any.whl.sigstore.json").write_text("{}")
    return tmp_path / "files"


def test_build_writes_hashed_links_and_requires_python(files_tree: Path, tmp_path: Path) -> None:
    out = tmp_path / "site"
    projects = simple_index.build(files_tree, out)
    assert [f.filename for f in projects["projectair"]] == [
        "projectair-1.4.0-py3-none-any.whl",
        "projectair-1.4.0.tar.gz",
    ]
    page = (out / "simple" / "projectair" / "index.html").read_text()
    wheel = files_tree / "projectair" / "projectair-1.4.0-py3-none-any.whl"
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    assert f"../../files/projectair/projectair-1.4.0-py3-none-any.whl#sha256={digest}" in page
    assert 'data-requires-python="&gt;=3.10"' in page
    assert "sigstore.json" not in page
    assert '<a href="projectair/">projectair</a>' in (out / "simple" / "index.html").read_text()
    assert "--index-url https://packages.vindicara.io/simple/" in (out / "index.html").read_text()


def test_normalize_follows_pep_503() -> None:
    assert simple_index.normalize("Project_AIR.sdk") == "project-air-sdk"


def test_project_of_reads_wheel_and_sdist_names() -> None:
    assert simple_index.project_of("projectair-1.4.0-py3-none-any.whl") == "projectair"
    assert simple_index.project_of("projectair-1.4.0.tar.gz") == "projectair"
    with pytest.raises(simple_index.PackageIndexError):
        simple_index.project_of("projectair-1.4.0.zip")


def test_file_from_another_project_is_refused(files_tree: Path, tmp_path: Path) -> None:
    _wheel(files_tree / "projectair", "1.4.0").rename(files_tree / "projectair" / "other-1.0-py3-none-any.whl")
    with pytest.raises(simple_index.PackageIndexError, match="does not belong"):
        simple_index.build(files_tree, tmp_path / "site")


def test_unsafe_filename_is_refused(files_tree: Path, tmp_path: Path) -> None:
    (files_tree / "projectair" / "projectair-1.4.0-py3-none-any.whl").rename(
        files_tree / "projectair" / 'projectair-1.4.0"><script>.whl'
    )
    with pytest.raises(simple_index.PackageIndexError, match="unsafe filename"):
        simple_index.build(files_tree, tmp_path / "site")


def test_empty_tree_is_refused(tmp_path: Path) -> None:
    (tmp_path / "files").mkdir()
    with pytest.raises(simple_index.PackageIndexError, match="no wheels"):
        simple_index.build(tmp_path / "files", tmp_path / "site")


def _pypi(files: dict[str, bytes], yanked: str | None = None) -> dict[str, object]:
    entries = [
        {
            "filename": name,
            "url": f"https://files.pythonhosted.org/packages/{name}",
            "digests": {"sha256": hashlib.sha256(body).hexdigest()},
            "yanked": name == yanked,
        }
        for name, body in files.items()
    ]
    return {"releases": {"1.3.1": entries}}


def test_import_keeps_only_matching_digests(tmp_path: Path) -> None:
    bodies = {"projectair-1.3.1-py3-none-any.whl": b"wheel", "projectair-1.3.1.tar.gz": b"sdist"}
    served = {f"https://files.pythonhosted.org/packages/{k}": v for k, v in bodies.items()}
    served["https://pypi.org/pypi/projectair/json"] = json.dumps(_pypi(bodies)).encode()
    added = import_history.import_history("projectair", tmp_path, served.__getitem__)
    assert sorted(added) == sorted(bodies)
    assert import_history.import_history("projectair", tmp_path, served.__getitem__) == []


def test_import_refuses_tampered_download(tmp_path: Path) -> None:
    bodies = {"projectair-1.3.1-py3-none-any.whl": b"wheel"}
    served = {
        "https://pypi.org/pypi/projectair/json": json.dumps(_pypi(bodies)).encode(),
        "https://files.pythonhosted.org/packages/projectair-1.3.1-py3-none-any.whl": b"tampered",
    }
    with pytest.raises(import_history.HistoryError, match="does not match"):
        import_history.import_history("projectair", tmp_path, served.__getitem__)
    assert not (tmp_path / "projectair" / "projectair-1.3.1-py3-none-any.whl").exists()


def test_import_skips_yanked_and_refuses_other_hosts() -> None:
    document = _pypi({"projectair-1.0.0.tar.gz": b"x"}, yanked="projectair-1.0.0.tar.gz")
    assert import_history.release_files(document) == []
    bad = _pypi({"projectair-1.0.0.tar.gz": b"x"})
    releases = bad["releases"]
    assert isinstance(releases, dict)
    releases["1.3.1"][0]["url"] = "https://example.com/projectair-1.0.0.tar.gz"
    with pytest.raises(import_history.HistoryError, match="unexpected download host"):
        import_history.release_files(bad)
