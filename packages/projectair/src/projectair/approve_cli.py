"""CLI command for Layer 3 step-up approval against an Auth0 tenant.

Three modes, picked by flag combination:

- ``--token <jwt>``: caller already has a verified Auth0 access token
  (e.g. from a custom approval router). Submit it directly.
- ``--device``: run the OAuth 2.0 Device Authorization Grant. CLI prints
  a user code + verification URL; operator authenticates on their phone
  or laptop; CLI polls Auth0's token endpoint and submits the resulting
  token automatically.
- ``--authorize-url``: just print the Auth0 ``/authorize`` URL for a
  browser-based flow. The receiving service swaps the code for a token
  and submits it via ``--token`` later.

All three end at the same point: ``recorder.approve(challenge_id, token)``
verifies the token and unblocks the halted action on the chain.

Before ``--token`` or ``--device`` submits anything, the CLI verifies the
chain, shows the approver the halted action, the steps leading up to it,
and the detector findings so far, and asks for confirmation (``--yes``
skips the prompt for automation). The approval is signed with the chain's
own key (``--signing-key-file`` or ``AIRSDK_SIGNING_KEY``), links to the
chain's current head, and names the exact halted record it authorizes.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

import typer

from airsdk import __version__ as airsdk_version
from airsdk.agdr import SigningKey, load_chain
from airsdk.containment import (
    ApprovalInvalidError,
    Auth0Claims,
    Auth0DeviceFlowError,
    Auth0Tenant,
    Auth0Verifier,
    build_authorize_url,
    make_pkce_pair,
    poll_device_token,
    start_device_flow,
)
from airsdk.containment.challenge import (
    ChallengeContext,
    load_challenge_context,
    token_jti_already_used,
)
from airsdk.containment.exceptions import ChallengeNotFoundError
from airsdk.containment.operator_approval import append_operator_approval, check_operator_key
from airsdk.recorder import resolve_signing_key
from airsdk.types import HumanApproval, SignatureMeaning
from projectair._approval_context import render_challenge


def register(app: typer.Typer) -> None:
    """Attach the approve command to ``app``."""
    app.command(name="approve")(approve_cmd)


def approve_cmd(
    chain: Path = typer.Option(..., "--chain", exists=True, dir_okay=False, help="Chain JSONL file."),
    challenge_id: str = typer.Option(..., "--challenge-id", help="Challenge id from the StepUpRequiredError."),
    tenant_domain: str = typer.Option(..., "--tenant", help="Auth0 tenant domain, e.g. example.us.auth0.com."),
    audience: str = typer.Option(..., "--audience", help="Auth0 API identifier the token is for."),
    client_id: str | None = typer.Option(None, "--client-id", help="Auth0 application client id (required for --device or --authorize-url)."),
    token: str | None = typer.Option(None, "--token", help="Pre-obtained Auth0 access token (mode A)."),
    use_device: bool = typer.Option(False, "--device", help="Run the OAuth 2.0 Device Authorization Grant (mode B)."),
    print_authorize_url: bool = typer.Option(False, "--authorize-url", help="Print an Auth0 /authorize URL for browser flow (mode C)."),
    redirect_uri: str = typer.Option("", "--redirect-uri", help="Required with --authorize-url."),
    scope: str = typer.Option("openid email profile", "--scope", help="OAuth scope; default 'openid email profile'."),
    poll_timeout_seconds: float = typer.Option(300.0, "--poll-timeout", help="Max seconds to poll the token endpoint in --device mode."),
    jwks_uri: str | None = typer.Option(None, "--jwks-uri", help="Override the JWKS URI used for token verification (defaults to https://<tenant>/.well-known/jwks.json). Use for testing against a local IdP."),
    issuer: str | None = typer.Option(None, "--issuer", help="Override the expected issuer claim (defaults to https://<tenant>/). Use for testing."),
    signing_key_file: Path | None = typer.Option(None, "--signing-key-file", exists=True, dir_okay=False, help="File holding the chain's signing key (PEM or hex seed). Defaults to AIRSDK_SIGNING_KEY. Never pass the key itself on the command line."),
    deny: bool = typer.Option(False, "--deny", help="Record a signed denial instead of an approval; the halted action never runs."),
    assume_yes: bool = typer.Option(False, "--yes", help="Skip the confirmation prompt after the halted action is shown (for automation)."),
) -> None:
    """Submit a Layer 3 step-up approval to a halted chain."""
    modes = [token is not None, use_device, print_authorize_url]
    if sum(modes) != 1:
        typer.secho(
            "Pick exactly one of --token, --device, or --authorize-url",
            fg=typer.colors.RED,
        )
        raise typer.Exit(code=2)

    tenant = Auth0Tenant(
        domain=tenant_domain,
        audience=audience,
        client_id=client_id,
        scope=scope,
    )

    if print_authorize_url:
        if redirect_uri == "":
            typer.secho("--authorize-url requires --redirect-uri", fg=typer.colors.RED)
            raise typer.Exit(code=2)
        if client_id is None:
            typer.secho("--authorize-url requires --client-id", fg=typer.colors.RED)
            raise typer.Exit(code=2)
        verifier_str, challenge_str = make_pkce_pair()
        url = build_authorize_url(
            tenant,
            challenge_id=challenge_id,
            redirect_uri=redirect_uri,
            code_challenge=challenge_str,
        )
        typer.secho(f"\n[AIR v{airsdk_version}] Authorize URL:", fg=typer.colors.WHITE, bold=True)
        typer.echo(f"\n  {url}\n")
        typer.secho("PKCE code_verifier (use when exchanging the code):")
        typer.echo(f"  {verifier_str}")
        typer.secho(
            "\nAfter the operator authenticates and your service swaps the code for a token, "
            "re-run with --token <jwt> to submit the approval.",
        )
        return

    if use_device and client_id is None:
        typer.secho("--device requires --client-id", fg=typer.colors.RED)
        raise typer.Exit(code=2)

    key = _load_signing_key(signing_key_file)
    decision = "deny" if deny else "approve"
    context = _review_challenge(chain, challenge_id, key, decision, assume_yes=assume_yes)
    if use_device:
        token = _run_device_flow(tenant, poll_timeout_seconds)

    assert token is not None
    _submit_approval(chain, context, decision, tenant, token, key, jwks_uri=jwks_uri, issuer=issuer)


def _review_challenge(
    chain: Path, challenge_id: str, signing_key: SigningKey, decision: str, *, assume_yes: bool
) -> ChallengeContext:
    """Show the approver what they are authorizing; refuse on any doubt.

    Runs before anyone authenticates, so a bad chain or the wrong key
    fails here rather than after the approver has signed in.
    """
    try:
        records = load_chain(chain)
        check_operator_key(records, signing_key)
        context = load_challenge_context(records, challenge_id)
    except (ApprovalInvalidError, ChallengeNotFoundError) as exc:
        typer.secho(f"  Refusing to approve: {exc}", fg=typer.colors.RED, bold=True)
        raise typer.Exit(code=1) from exc
    render_challenge(context, decision)
    if not assume_yes and not typer.confirm(f"{decision.capitalize()} this action?", default=False):
        typer.secho("  Nothing recorded. The action stays halted.", fg=typer.colors.YELLOW)
        raise typer.Exit(code=1)
    return context


def _run_device_flow(tenant: Auth0Tenant, poll_timeout_seconds: float) -> str:
    typer.secho(
        f"\n[AIR v{airsdk_version}] Starting OAuth 2.0 Device Authorization Grant",
        fg=typer.colors.WHITE,
        bold=True,
    )
    typer.secho(f"  Auth0 tenant: {tenant.domain}")
    auth = start_device_flow(tenant)
    typer.echo("")
    typer.secho("On any device, open:", fg=typer.colors.BRIGHT_WHITE)
    typer.secho(f"  {auth.verification_uri}", fg=typer.colors.CYAN, bold=True)
    typer.secho("And enter user code:", fg=typer.colors.BRIGHT_WHITE)
    typer.secho(f"  {auth.user_code}", fg=typer.colors.YELLOW, bold=True)
    typer.echo("")
    typer.secho(
        f"  (or open this URL directly to skip the user-code prompt:\n  {auth.verification_uri_complete})",
    )
    typer.echo("")
    typer.secho(
        f"Polling for approval (timeout {poll_timeout_seconds:.0f}s)...",
    )
    start = time.monotonic()
    try:
        token = poll_device_token(
            tenant,
            auth.device_code,
            interval=auth.interval,
            max_poll_seconds=poll_timeout_seconds,
        )
    except Auth0DeviceFlowError as exc:
        typer.secho(f"\n  Device flow failed: {exc}", fg=typer.colors.RED, bold=True)
        raise typer.Exit(code=1) from exc
    elapsed = time.monotonic() - start
    typer.secho(f"  Approved (after {elapsed:.1f}s).", fg=typer.colors.GREEN)
    return token


def _submit_approval(
    chain: Path,
    context: ChallengeContext,
    decision: str,
    tenant: Auth0Tenant,
    token: str,
    signing_key: SigningKey,
    *,
    jwks_uri: str | None = None,
    issuer: str | None = None,
) -> None:
    """Verify the token and sign the approval onto the head of the chain.

    This is the operator path: it runs in a different process from the
    agent and shares only the chain file. It records the verified human
    decision; it does not resume the halted agent. Nothing in the SDK
    reads an approval back off the chain, so in-process resumption is
    ``AIRRecorder.approve``.
    """
    typer.secho(
        f"\n[AIR v{airsdk_version}] Submitting approval for challenge {context.challenge_id}",
        fg=typer.colors.WHITE,
        bold=True,
    )
    verifier = Auth0Verifier(
        issuer=issuer or tenant.issuer,
        audience=tenant.audience,
        jwks_uri=jwks_uri,
    )
    try:
        claims = verifier.verify(token)
        if token_jti_already_used(load_chain(chain), claims.jti):
            raise ApprovalInvalidError(
                f"token jti {claims.jti!r} already approved another challenge; replayed tokens are rejected",
            )
        append_operator_approval(chain, _approval(context, decision, token, claims), signing_key)
    except ApprovalInvalidError as exc:
        typer.secho(f"  Approval refused: {exc}", fg=typer.colors.RED, bold=True)
        raise typer.Exit(code=1) from exc
    typer.secho(
        f"  Verified token from {claims.email or claims.sub} ({claims.issuer})",
        fg=typer.colors.GREEN,
    )
    typer.secho(f"  HUMAN_APPROVAL ({decision}) appended to {chain}", fg=typer.colors.GREEN)


def _approval(context: ChallengeContext, decision: str, token: str, claims: Auth0Claims) -> HumanApproval:
    # Part 11 meaning: approving signs the action off; denying takes
    # responsibility for stopping it.
    meaning = SignatureMeaning.RESPONSIBILITY if decision == "deny" else SignatureMeaning.APPROVAL
    return HumanApproval(
        challenge_id=context.challenge_id,
        decision=decision,
        meaning=meaning,
        approver_sub=claims.sub,
        approver_email=claims.email,
        issuer=claims.issuer,
        audience=claims.audience,
        token_jti=claims.jti,
        issued_at=claims.issued_at,
        expires_at=claims.expires_at,
        signed_token=token,
        approved_step_id=context.halted.step_id,
        approved_content_hash=context.halted.content_hash,
    )


def _load_signing_key(signing_key_file: Path | None) -> SigningKey:
    """The chain's signing key, from ``--signing-key-file`` or ``AIRSDK_SIGNING_KEY``."""
    raw = signing_key_file.read_text() if signing_key_file is not None else os.environ.get("AIRSDK_SIGNING_KEY")
    if raw is None:
        typer.secho(
            "  The approval must be signed with the chain's signing key. "
            "Pass --signing-key-file or set AIRSDK_SIGNING_KEY.",
            fg=typer.colors.RED,
            bold=True,
        )
        raise typer.Exit(code=2)
    try:
        key = resolve_signing_key(raw)
    except ValueError as exc:
        typer.secho(f"  Could not load the signing key: {exc}", fg=typer.colors.RED, bold=True)
        raise typer.Exit(code=2) from exc
    assert key is not None
    return key
