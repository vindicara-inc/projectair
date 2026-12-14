"""The approval relay, end to end and offline.

1. A throwaway identity provider (RSA key, JWKS served locally) mints tokens.
2. AIR Cloud runs in-process with in-memory stores and trusts that provider.
3. The approver signs in (POST /v1/auth/exchange); the owner key goes to the agent.
4. The agent mirrors to AIR Cloud, tries a step-up action, halts, and waits.
5. GET /v1/runs/{id} shows the challenge as pending, with the halted action.
6. The approver signs in fresh (step-up) and POSTs the approval with that token.
7. The agent fetches it, verifies the token against the IdP itself, signs the
   HUMAN_APPROVAL with its own key, and resumes.
8. The chain verifies with intact key custody; the run shows "approved"; the
   relay answers 410 and has dropped the token; the approval token cannot be
   used to sign in.

Usage: python scripts/e2e_approval_relay.py  (from the repo root, with the
engine venv active). Exits non-zero on the first failed step.
"""
# ruff: noqa: PT018  (a proof runner: compound asserts read as steps)
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

AUDIENCE = "https://api.vindicara.io"
CLIENT_ID = "e2e-client"
PORT = 9478
CLOUD_URL = f"http://127.0.0.1:{PORT}"
SEED = "5a" * 32


def _jwks_server(public_pem: bytes) -> str:
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(serialization.load_pem_public_key(public_pem), as_dict=True)
    jwk["kid"] = "e2e"
    body = json.dumps({"keys": [jwk]}).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            return None

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}/"


def _start_cloud(issuer: str) -> None:
    import uvicorn

    from vindicara.cloud.factory import create_air_cloud_app
    from vindicara.cloud.signup import ServiceOidc

    os.environ.setdefault("VINDICARA_SESSION_SECRET", "e2e-session-secret-0000000000000000")
    oidc = ServiceOidc(issuer=issuer, audience=AUDIENCE, jwks_uri=f"{issuer}.well-known/jwks.json",
                       client_ids=frozenset({CLIENT_ID}))
    app = create_air_cloud_app(service_oidc=oidc, cloud_url=CLOUD_URL, console_url="http://127.0.0.1:5173/flightdeck")
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(50):
        try:
            urllib.request.urlopen(f"{CLOUD_URL}/health", timeout=1).read()  # noqa: S310
            return
        except (urllib.error.URLError, OSError):
            time.sleep(0.1)
    raise SystemExit("AIR Cloud did not start")


def _call(method: str, path: str, *, body: dict[str, object] | None = None,
          headers: dict[str, str] | None = None) -> tuple[int, dict[str, object]]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(  # noqa: S310
        f"{CLOUD_URL}{path}", data=data, method=method, headers={"Content-Type": "application/json", **(headers or {})},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode() or "{}")


def _wait_for(check: object, what: str, timeout: float = 15.0) -> dict[str, object]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = check()  # type: ignore[operator]
        if found:
            return found  # type: ignore[no-any-return]
        time.sleep(0.2)
    raise SystemExit(f"timed out waiting for {what}")


def main() -> int:
    started = time.monotonic()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    issuer = _jwks_server(public_pem)
    _start_cloud(issuer)

    def token() -> str:
        now = int(time.time())
        return jwt.encode(
            {"iss": issuer, "aud": AUDIENCE, "sub": "auth0|approver", "azp": CLIENT_ID, "email": "lead@example.com",
             "email_verified": True, "iat": now, "exp": now + 600, "jti": uuid.uuid4().hex},
            key, algorithm="RS256", headers={"kid": "e2e"},
        )

    print("1. approver signs in: POST /v1/auth/exchange")
    status, signin = _call("POST", "/v1/auth/exchange", body={"token": token()})
    assert status == 201, (status, signin)
    session = {"Authorization": f"Bearer {signin['session_token']}"}

    print("2. agent mirrors to AIR Cloud, tries wire_funds, halts, waits")
    os.environ.update({"AIRSDK_CLOUD_API_KEY": str(signin["api_key"]), "AIRSDK_CLOUD_URL": CLOUD_URL})
    os.environ.pop("AIRSDK_CLOUD", None)
    from airsdk.agdr import load_chain, verify_chain
    from airsdk.containment import Auth0Verifier, ContainmentPolicy, StepUpRequiredError
    from airsdk.key_custody import KeyCustodyStatus, verify_key_custody
    from airsdk.recorder import AIRRecorder
    from airsdk.types import AgDRRecord, VerificationStatus

    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "chain.jsonl"
        recorder = AIRRecorder(
            log_path, key=SEED, live=False,
            containment=ContainmentPolicy(step_up_for_actions=[{"tool": "wire_funds"}]),
            auth0_verifier=Auth0Verifier(issuer, AUDIENCE, jwks_uri=f"{issuer}.well-known/jwks.json"),
        )
        recorder.llm_start(prompt="Pay invoice INV-2291 to the new vendor account")
        try:
            recorder.tool_start(tool_name="wire_funds", tool_args={"amount_usd": 4820, "account": "DE89 3704 0044"})
            raise SystemExit("expected the step-up rule to halt wire_funds")
        except StepUpRequiredError as halt:
            challenge_id = halt.challenge_id
        run_id = str(recorder.run_id)
        outcome: dict[str, AgDRRecord | BaseException] = {}

        def wait() -> None:
            try:
                outcome["resumed"] = recorder.wait_for_approval(challenge_id, timeout=30, poll_interval=0.2)
            except BaseException as exc:
                outcome["error"] = exc

        waiter = threading.Thread(target=wait)
        waiter.start()

        print("3. Flightdeck: the run shows the challenge as pending")
        def pending() -> dict[str, object] | None:
            code, detail = _call("GET", f"/v1/runs/{run_id}", headers=session)
            challenges = detail.get("challenges") if code == 200 else None
            return challenges[0] if isinstance(challenges, list) and challenges else None  # type: ignore[no-any-return]
        challenge = _wait_for(pending, "the halted record to reach AIR Cloud")
        assert challenge["status"] == "pending" and challenge["tool_name"] == "wire_funds", challenge
        print(f"   {challenge['tool_name']} {challenge['tool_args']}: {challenge['blocked_reason']}")

        print("4. approver steps up (fresh sign-in) and approves")
        approval_token = token()
        status, receipt = _call("POST", f"/v1/runs/{run_id}/approvals", headers=session, body={
            "challenge_id": challenge_id, "decision": "approve",
            "approved_content_hash": challenge["content_hash"], "token": approval_token,
        })
        assert status == 201 and "token" not in receipt, (status, receipt)

        print("5. agent verifies the relayed token itself, signs, resumes")
        waiter.join(timeout=35)
        assert "error" not in outcome, outcome.get("error")
        resumed = outcome["resumed"]
        assert isinstance(resumed, AgDRRecord) and resumed.payload.tool_name == "wire_funds" and not resumed.payload.blocked
        recorder.tool_end(tool_output="wire queued: ref W-55120")

        records = load_chain(log_path)
        assert verify_chain(records).status == VerificationStatus.OK
        assert verify_key_custody(records).status == KeyCustodyStatus.OK
        approval = records[-3].payload.human_approval
        assert approval is not None and approval.approver_email == "lead@example.com"
        assert approval.approved_content_hash == challenge["content_hash"]
        print(f"   chain verifies, custody intact; approved by {approval.approver_email}")

        print("6. relay: run shows approved, token served no more, token cannot sign in")
        def approved() -> dict[str, object] | None:
            found = pending()
            return found if found and found["status"] == "approved" else None
        final = _wait_for(approved, "the approval to reach AIR Cloud")
        assert final["decision"] == "approve", final
        status, _ = _call("GET", f"/v1/runs/{run_id}/approvals/{challenge_id}", headers={"X-API-Key": str(signin["api_key"])})
        assert status == 410, status
        status, refused = _call("POST", "/v1/auth/exchange", body={"token": approval_token})
        assert status == 401, (status, refused)

    print(f"\nPASS in {time.monotonic() - started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
