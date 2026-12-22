"""Count projectair installs from the packages.vindicara.io download log.

Counts completed wheel and sdist downloads by real package installers. pip and
uv say in their user agent when they run in CI, so automated installs are
reported apart from the rest. The log holds no IP addresses: these are
downloads, not distinct people.

Run: ``python scripts/release/install_counts.py --days 30``
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from urllib.parse import unquote

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

LOG_GROUP = "/vindicara/packages/downloads"
REGION = "us-east-1"
FILE_RE = re.compile(r"^/files/projectair/projectair-(\d[^-/]*?)(?:-[^/]+\.whl|\.tar\.gz)$")
STREAM_PREFIX = "CloudFront_"  # AWS also writes a plain-text setup note in a stream of its own
INSTALLER_RE = re.compile(r"^(pip|uv|poetry|pdm|pipenv)/", re.IGNORECASE)


@dataclass
class Counts:
    """Installer downloads, split into CI and everything else."""

    unmarked: int = 0
    ci: int = 0
    versions: Counter[str] = field(default_factory=Counter)
    countries: Counter[str] = field(default_factory=Counter)
    installers: Counter[str] = field(default_factory=Counter)


def _is_ci(agent: str) -> bool:
    """True when the installer's own metadata says it is running in CI."""
    start = agent.find("{")
    if start == -1:
        return False
    try:
        metadata = json.loads(agent[start:])
    except json.JSONDecodeError:
        return False
    return isinstance(metadata, dict) and metadata.get("ci") is True


def tally(records: Iterable[dict[str, str]]) -> Counts:
    """Fold log records into counts; versions and countries exclude CI."""
    counts = Counts()
    for record in records:
        # 200 only: uv reads wheel metadata with range requests, which log as 206.
        if record.get("cs-method") != "GET" or str(record.get("sc-status")) != "200":
            continue
        file = FILE_RE.match(record.get("cs-uri-stem", ""))
        agent = unquote(record.get("cs(User-Agent)", ""))
        installer = INSTALLER_RE.match(agent)
        if file is None or installer is None:
            continue
        if _is_ci(agent):
            counts.ci += 1
            continue
        counts.unmarked += 1
        counts.versions[file.group(1)] += 1
        counts.countries[record.get("c-country", "-")] += 1
        counts.installers[installer.group(1).lower()] += 1
    return counts


def read_log(days: int) -> Iterator[dict[str, str]]:
    """Yield every log record from the last ``days`` days."""
    import boto3

    start = datetime.now(UTC) - timedelta(days=days)
    pages = boto3.client("logs", region_name=REGION).get_paginator("filter_log_events")
    for page in pages.paginate(
        logGroupName=LOG_GROUP, logStreamNamePrefix=STREAM_PREFIX, startTime=int(start.timestamp() * 1000)
    ):
        for event in page["events"]:
            yield json.loads(event["message"])


def render(counts: Counts, days: int) -> str:
    """The report as plain text."""
    lines = [
        f"projectair installs from packages.vindicara.io, last {days} days",
        f"  Not marked as CI: {counts.unmarked}",
        f"  Marked as CI:     {counts.ci}",
    ]
    for title, counter in (
        ("Version", counts.versions),
        ("Country", counts.countries),
        ("Installer", counts.installers),
    ):
        if counter:
            lines.append(f"  {title}: " + ", ".join(f"{name} {n}" for name, n in counter.most_common(10)))
    lines.append("These are downloads, not distinct people.")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Count projectair installs from the download log.")
    parser.add_argument("--days", type=int, default=30)
    days = parser.parse_args().days
    if days < 1:
        parser.error("--days must be at least 1")
    sys.stdout.write(render(tally(read_log(days)), days) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
