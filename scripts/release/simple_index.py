"""Build the static package index served at packages.vindicara.io.

The index follows the Simple Repository API (PEP 503) so pip and uv install
from it with ``--index-url https://packages.vindicara.io/simple/``. Files live
under ``<files>/<project>/<filename>``; the builder hashes every file, reads
``Requires-Python`` from the wheel or sdist metadata, and writes:

* ``<out>/simple/index.html``: one link per project we publish
* ``<out>/simple/<project>/index.html``: one link per file, with a
  ``#sha256=`` fragment and ``data-requires-python``
* ``<out>/index.html``: the human landing page with install instructions

Standard library only, so the release workflow runs it without installing the
engine. Run: ``python scripts/release/simple_index.py --files site/files --out site``
"""

from __future__ import annotations

import argparse
import hashlib
import html
import logging
import re
import tarfile
import zipfile
from dataclasses import dataclass
from email.parser import HeaderParser
from pathlib import Path

INDEX_HOST = "https://packages.vindicara.io"
REPOSITORY_VERSION = "1.0"
SAFE_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
DIST_SUFFIXES = (".whl", ".tar.gz")

log = logging.getLogger("simple_index")


class PackageIndexError(ValueError):
    """A file in the files tree cannot be published as-is."""


@dataclass(frozen=True)
class DistFile:
    filename: str
    sha256: str
    requires_python: str | None


def normalize(name: str) -> str:
    """PEP 503 name normalization."""
    return re.sub(r"[-_.]+", "-", name).lower()


def project_of(filename: str) -> str:
    """Normalized project name from a wheel or sdist filename."""
    if filename.endswith(".whl"):
        return normalize(filename.split("-", 1)[0])
    if filename.endswith(".tar.gz"):
        return normalize(filename[: -len(".tar.gz")].rsplit("-", 1)[0])
    raise PackageIndexError(f"not a wheel or sdist: {filename}")


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _metadata_text(path: Path) -> str:
    if path.name.endswith(".whl"):
        with zipfile.ZipFile(path) as wheel:
            names = [n for n in wheel.namelist() if n.count("/") == 1 and n.endswith(".dist-info/METADATA")]
            if len(names) != 1:
                raise PackageIndexError(f"{path.name}: expected one .dist-info/METADATA, found {len(names)}")
            return wheel.read(names[0]).decode("utf-8")
    with tarfile.open(path, "r:gz") as sdist:
        members = [
            m for m in sdist.getmembers() if m.isfile() and m.name.count("/") == 1 and m.name.endswith("/PKG-INFO")
        ]
        if len(members) != 1:
            raise PackageIndexError(f"{path.name}: expected one top-level PKG-INFO, found {len(members)}")
        extracted = sdist.extractfile(members[0])
        if extracted is None:
            raise PackageIndexError(f"{path.name}: PKG-INFO is unreadable")
        return extracted.read().decode("utf-8")


def requires_python_of(path: Path) -> str | None:
    value = HeaderParser().parsestr(_metadata_text(path)).get("Requires-Python")
    return value.strip() if value else None


def scan(files_dir: Path) -> dict[str, list[DistFile]]:
    """Every publishable file under ``files_dir``, grouped by normalized project."""
    projects: dict[str, list[DistFile]] = {}
    for project_dir in sorted(p for p in files_dir.iterdir() if p.is_dir()):
        project = normalize(project_dir.name)
        if project != project_dir.name:
            raise PackageIndexError(f"directory {project_dir.name!r} must be named {project!r}")
        for path in sorted(project_dir.iterdir()):
            if not path.name.endswith(DIST_SUFFIXES):
                continue
            if not SAFE_FILENAME.match(path.name):
                raise PackageIndexError(f"unsafe filename: {path.name!r}")
            if project_of(path.name) != project:
                raise PackageIndexError(f"{path.name} does not belong to {project}")
            projects.setdefault(project, []).append(
                DistFile(path.name, sha256_of(path), requires_python_of(path)),
            )
    return projects


def _page(title: str, body: str) -> str:
    return (
        "<!DOCTYPE html>\n<html>\n<head>\n"
        f'<meta name="pypi:repository-version" content="{REPOSITORY_VERSION}">\n'
        f"<title>{html.escape(title)}</title>\n</head>\n<body>\n{body}</body>\n</html>\n"
    )


def render_project(project: str, files: list[DistFile]) -> str:
    links = []
    for dist in files:
        href = f"../../files/{project}/{dist.filename}#sha256={dist.sha256}"
        attrs = f' data-requires-python="{html.escape(dist.requires_python)}"' if dist.requires_python else ""
        links.append(f'<a href="{html.escape(href)}"{attrs}>{html.escape(dist.filename)}</a><br>\n')
    return _page(f"Links for {project}", f"<h1>Links for {html.escape(project)}</h1>\n{''.join(links)}")


def render_root(projects: list[str]) -> str:
    links = "".join(f'<a href="{html.escape(p)}/">{html.escape(p)}</a><br>\n' for p in projects)
    return _page("Simple index", links)


def render_landing(projects: list[str]) -> str:
    rows = "".join(f"<pre>pip install {html.escape(p)} --index-url {INDEX_HOST}/simple/</pre>\n" for p in projects)
    body = (
        "<h1>Project AIR packages</h1>\n"
        "<p>Official releases of Project AIR by Vindicara. Install with pip or uv:</p>\n"
        f"{rows}"
        "<p>Every file is signed. Each release file has a matching <code>.sigstore.json</code> bundle "
        "next to it, and every link in the index carries the file's SHA-256.</p>\n"
        '<p>Source: <a href="https://github.com/vindicara-inc/projectair">github.com/vindicara-inc/projectair</a></p>\n'
    )
    return _page("Project AIR packages", body)


def build(files_dir: Path, out_dir: Path) -> dict[str, list[DistFile]]:
    projects = scan(files_dir)
    if not projects:
        raise PackageIndexError(f"no wheels or sdists under {files_dir}")
    simple = out_dir / "simple"
    for project, files in projects.items():
        (simple / project).mkdir(parents=True, exist_ok=True)
        (simple / project / "index.html").write_text(render_project(project, files), encoding="utf-8")
    names = sorted(projects)
    (simple / "index.html").write_text(render_root(names), encoding="utf-8")
    (out_dir / "index.html").write_text(render_landing(names), encoding="utf-8")
    return projects


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--files", type=Path, required=True, help="files tree: <files>/<project>/<filename>")
    parser.add_argument("--out", type=Path, required=True, help="where simple/ and index.html are written")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    for project, files in build(args.files, args.out).items():
        log.info("%s: %d files", project, len(files))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
