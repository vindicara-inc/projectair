"""Append an operator-side HUMAN_APPROVAL to a chain on disk.

``AIRRecorder.approve`` is the in-process path: the agent's own recorder
verifies the token and resumes. The operator path (``air approve``) runs
in a different process and only shares the chain file, so it must write
a record that continues that chain exactly:

- ``prev_hash`` is the content hash of the record currently at the head,
  so ``verify_chain`` still walks cleanly; and
- the record is signed by the chain's currently authorized key, so
  ``verify_key_custody`` (and ``air health``) still pass.

Both are checked before anything is written. A chain that fails
integrity or custody, or a key that is not the authorized one, refuses.
"""
from __future__ import annotations

from pathlib import Path

from airsdk.agdr import Signer, SigningKey, load_chain, verify_chain
from airsdk.containment.exceptions import ApprovalInvalidError
from airsdk.key_custody import KeyCustodyStatus, verify_key_custody
from airsdk.transport import FileTransport
from airsdk.types import AgDRRecord, HumanApproval, StepKind, VerificationStatus


def authorized_head_key(records: list[AgDRRecord]) -> str:
    """Public key that must sign the next record appended to ``records``."""
    head = records[-1]
    if head.kind == StepKind.KEY_TRANSITION and head.payload.key_transition is not None:
        return head.payload.key_transition.new_signer_key
    return head.signer_key


def check_operator_key(records: list[AgDRRecord], signing_key: SigningKey) -> Signer:
    """Return a signer that continues ``records``, or refuse.

    Raises ``ApprovalInvalidError`` when the chain is empty, fails integrity
    or custody, or ``signing_key`` is not the chain's authorized key.
    """
    if not records:
        raise ApprovalInvalidError("chain is empty; there is nothing to approve")
    integrity = verify_chain(records)
    if integrity.status != VerificationStatus.OK:
        raise ApprovalInvalidError(f"chain does not verify ({integrity.status.value}): {integrity.reason}")
    custody = verify_key_custody(records)
    if custody.status != KeyCustodyStatus.OK:
        raise ApprovalInvalidError(f"chain key custody fails ({custody.status.value}): {custody.reason}")
    signer = Signer(signing_key, prev_hash=records[-1].content_hash)
    expected = authorized_head_key(records)
    if signer.public_key_hex != expected:
        raise ApprovalInvalidError(
            "signing key is not the chain's authorized key "
            f"(expected {expected}, got {signer.public_key_hex}); an approval "
            "signed by any other key would break key custody",
        )
    return signer


def append_operator_approval(
    chain: Path,
    approval: HumanApproval,
    signing_key: SigningKey,
) -> AgDRRecord:
    """Sign ``approval`` onto the head of ``chain`` and fsync it to disk.

    The chain is re-read here, not reused from an earlier review, so the
    record links to whatever is actually at the head at write time.
    """
    signer = check_operator_key(load_chain(chain), signing_key)
    record = signer.sign(
        kind=StepKind.HUMAN_APPROVAL,
        payload={"challenge_id": approval.challenge_id, "human_approval": approval},
    )
    FileTransport(chain).emit(record)
    return record
