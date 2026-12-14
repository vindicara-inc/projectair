"""Where AIR is installed from, in one place so every install hint agrees.

AIR releases are published to packages.vindicara.io, not PyPI. The index
answers for ``projectair`` itself and hands every dependency to the public
index, so one ``--index-url`` installs AIR and everything it needs.
"""

from __future__ import annotations

INDEX_URL = "https://packages.vindicara.io/simple/"
ANCHORING = "'projectair[anchoring]'"
PQC = "'projectair[pqc]'"
LANGFUSE = "'projectair[langfuse]'"


def pip_install(requirement: str = "projectair", *, upgrade: bool = False) -> str:
    """The pip command that installs ``requirement`` from the AIR package index.

    Pass extras already quoted for the shell, as ``PQC`` and ``ANCHORING`` are.
    """
    flag = "--upgrade " if upgrade else ""
    return f"pip install {flag}{requirement} --index-url {INDEX_URL}"
