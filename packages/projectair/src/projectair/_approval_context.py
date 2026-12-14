"""Terminal rendering of a step-up challenge for ``air approve``.

The approver sees the halted action, why it halted, the steps that led
up to it, and the detector findings so far, before they authenticate.
"""
from __future__ import annotations

import json

import typer

from airsdk.containment.challenge import ChallengeContext
from airsdk.types import AgDRRecord

_ARGS_LIMIT = 200
_SUMMARY_LIMIT = 80


def render_challenge(context: ChallengeContext, decision: str = "approve") -> None:
    """Print the halted action the approver is about to approve or deny."""
    halted = context.halted
    payload = halted.payload
    verb = "denying" if decision == "deny" else "approving"
    typer.secho(f"\nYou are {verb} a halted action", fg=typer.colors.YELLOW, bold=True)
    _row("Challenge", context.challenge_id)
    _row("Tool", payload.tool_name or "(unnamed)")
    _row("Arguments", _truncate(json.dumps(payload.tool_args or {}, sort_keys=True), _ARGS_LIMIT))
    _row("Why halted", payload.blocked_reason or "(no reason recorded)")
    _row("Step", f"index {context.halted_index}  ({halted.step_id})")
    _row("Signed at", halted.timestamp)
    _row("Chain", f"verified, {context.total_records} record(s)")

    typer.secho(f"\nLeading up to it (last {len(context.history)} step(s)):", bold=True)
    if not context.history:
        typer.echo("  (this is the first step on the chain)")
    first = context.halted_index - len(context.history)
    for offset, record in enumerate(context.history):
        typer.echo(f"  [{first + offset}] {record.kind.value:<16} {_summarize(record)}")

    typer.secho("\nDetector findings so far:", bold=True)
    if not context.findings:
        typer.echo("  none")
    for finding in context.findings:
        typer.secho(
            f"  {finding.detector_id:<8} {finding.severity.upper():<8} {finding.title}"
            f"  (step {finding.step_index})",
            fg=typer.colors.RED,
            bold=True,
        )
    typer.echo("")


def _row(label: str, value: str) -> None:
    typer.echo(f"  {label:<11} {value}")


def _summarize(record: AgDRRecord) -> str:
    payload = record.payload
    if payload.tool_name is not None:
        text = f"{payload.tool_name} {json.dumps(payload.tool_args or {}, sort_keys=True)}"
    else:
        text = next(
            (
                value
                # user_intent rides on every record, so it is the last resort.
                for value in (
                    payload.prompt,
                    payload.response,
                    payload.tool_output,
                    payload.final_output,
                    payload.user_intent,
                )
                if value
            ),
            "",
        )
    return _truncate(" ".join(text.split()), _SUMMARY_LIMIT)


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."
