"""Copy the releases already published on PyPI into the files tree, once.

packages.vindicara.io carries the full release history, so a project that pins
an older version keeps installing after the move off PyPI. This reads PyPI's
public JSON for the project (read-only, no account involved), downloads every
non-yanked wheel and sdist, and keeps a file only if its SHA-256 matches the
digest PyPI published for it. Files already in the tree are checked, never
replaced.

Run: ``python scripts/release/import_history.py --project projectair --files site/files``
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

JSON_URL = "https://pypi.org/pypi/{project}/json"
ALLOWED_DOWNLOAD_PREFIX = "https://files.pythonhosted.org/"
TIMEOUT_SECONDS = 60

log = logging.getLogger("import_history")

Fetch = Callable[[str], bytes]


class HistoryError(ValueError):
    """A release file could not be imported safely."""


@dataclass(frozen=True)
class ReleaseFile:
    filename: str
    url: str
    sha256: str


def fetch(url: str) -> bytes:
    if not url.startswith("https://"):
        raise HistoryError(f"refusing non-https url: {url}")
    with urllib.request.urlopen(url, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310 - https enforced above
        body: bytes = response.read()
        return body


def release_files(document: dict[str, object]) -> list[ReleaseFile]:
    """Every non-yanked file in a PyPI JSON document, oldest release first."""
    releases = document.get("releases")
    if not isinstance(releases, dict):
        raise HistoryError("PyPI JSON has no releases mapping")
    found: list[ReleaseFile] = []
    for version_files in releases.values():
        if not isinstance(version_files, list):
            continue
        for entry in version_files:
            if not isinstance(entry, dict) or entry.get("yanked") is True:
                continue
            filename, url, digests = entry.get("filename"), entry.get("url"), entry.get("digests")
            if not (isinstance(filename, str) and isinstance(url, str) and isinstance(digests, dict)):
                raise HistoryError(f"malformed file entry: {entry!r}")
            sha256 = digests.get("sha256")
            if not isinstance(sha256, str):
                raise HistoryError(f"{filename}: no sha256 digest")
            if not url.startswith(ALLOWED_DOWNLOAD_PREFIX):
                raise HistoryError(f"{filename}: unexpected download host in {url}")
            found.append(ReleaseFile(filename, url, sha256))
    return found


def import_history(project: str, files_dir: Path, get: Fetch = fetch) -> list[str]:
    """Download missing release files into ``files_dir/project``; return the names added."""
    document = json.loads(get(JSON_URL.format(project=project)))
    target = files_dir / project
    target.mkdir(parents=True, exist_ok=True)
    added: list[str] = []
    for release in release_files(document):
        path = target / release.filename
        if path.exists():
            if hashlib.sha256(path.read_bytes()).hexdigest() != release.sha256:
                raise HistoryError(f"{release.filename}: existing file does not match PyPI's digest")
            continue
        body = get(release.url)
        if hashlib.sha256(body).hexdigest() != release.sha256:
            raise HistoryError(f"{release.filename}: download does not match PyPI's digest")
        path.write_bytes(body)
        added.append(release.filename)
    return added


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--project", required=True)
    parser.add_argument("--files", type=Path, required=True)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    added = import_history(args.project, args.files)
    log.info("imported %d files for %s", len(added), args.project)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
