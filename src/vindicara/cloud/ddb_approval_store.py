"""DynamoDB-backed approval store for AIR Cloud.

Table schema:
    pk: run_key (String) = "{workspace_id}#{run_id}"
    sk: challenge_id (String)
    GSI 'by_token_sha256': pk token_sha256 (String), KEYS_ONLY, so the sign-in
        routes can refuse a token that was relayed as an approval
    attrs: decision_json (String, the decision without its token), token
           (String, removed by ``erase_token``), token_sha256, plus decision /
           submitted_at copied out for cheap inspection

``put_new`` is a conditional put on ``attribute_not_exists(challenge_id)``,
so two decisions racing for the same challenge resolve inside DynamoDB:
exactly one lands, the other gets ``ApprovalConflictError``. ``erase_token``
is conditional on the row existing, so it never creates a stub row.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

from botocore.exceptions import ClientError

from vindicara.cloud.approval_store import ApprovalConflictError, ApprovalDecision, run_key

if TYPE_CHECKING:
    from mypy_boto3_dynamodb.service_resource import Table

GSI_BY_TOKEN_SHA256 = "by_token_sha256"  # noqa: S105 - index name
_CONDITIONAL_CHECK_FAILED = "ConditionalCheckFailedException"


def _conditional_failed(exc: ClientError) -> bool:
    return exc.response.get("Error", {}).get("Code") == _CONDITIONAL_CHECK_FAILED


def _decode(item: dict[str, object]) -> ApprovalDecision:
    stored = ApprovalDecision.model_validate_json(str(item["decision_json"]))
    token = item.get("token")
    return stored.model_copy(update={"token": token if isinstance(token, str) else None})


class DDBApprovalStore:
    """DynamoDB-backed approval store for production AIR Cloud."""

    def __init__(self, table: Table) -> None:
        self._table = table

    def get(self, workspace_id: str, run_id: str, challenge_id: str) -> ApprovalDecision | None:
        resp = self._table.get_item(
            Key={"run_key": run_key(workspace_id, run_id), "challenge_id": challenge_id}, ConsistentRead=True
        )
        item = resp.get("Item")
        if item is None:
            return None
        return _decode(cast("dict[str, object]", item))

    def for_run(self, workspace_id: str, run_id: str) -> list[ApprovalDecision]:
        items: list[dict[str, object]] = []
        kwargs: dict[str, object] = {
            "KeyConditionExpression": "run_key = :rk",
            "ExpressionAttributeValues": {":rk": run_key(workspace_id, run_id)},
            "ConsistentRead": True,
        }
        resp = self._table.query(**kwargs)  # type: ignore[arg-type]
        items.extend(cast("list[dict[str, object]]", resp.get("Items", [])))
        last_key = resp.get("LastEvaluatedKey")
        while last_key:
            resp = self._table.query(ExclusiveStartKey=last_key, **kwargs)  # type: ignore[arg-type]
            items.extend(cast("list[dict[str, object]]", resp.get("Items", [])))
            last_key = resp.get("LastEvaluatedKey")
        return [_decode(item) for item in items]

    def put_new(self, decision: ApprovalDecision) -> None:
        item: dict[str, str] = {
            "run_key": run_key(decision.workspace_id, decision.run_id),
            "challenge_id": decision.challenge_id,
            "decision": decision.decision,
            "submitted_at": decision.submitted_at,
            "token_sha256": decision.token_sha256,
            "decision_json": decision.model_dump_json(exclude={"token"}),
        }
        if decision.token is not None:
            item["token"] = decision.token
        try:
            self._table.put_item(Item=item, ConditionExpression="attribute_not_exists(challenge_id)")
        except ClientError as exc:
            if _conditional_failed(exc):
                raise ApprovalConflictError(f"challenge {decision.challenge_id!r} already has a decision") from exc
            raise

    def is_approval_token(self, digest: str) -> bool:
        resp = self._table.query(
            IndexName=GSI_BY_TOKEN_SHA256,
            KeyConditionExpression="token_sha256 = :d",
            ExpressionAttributeValues={":d": digest},
            Limit=1,
        )
        return bool(resp.get("Items"))

    def erase_token(self, workspace_id: str, run_id: str, challenge_id: str) -> bool:
        try:
            self._table.update_item(
                Key={"run_key": run_key(workspace_id, run_id), "challenge_id": challenge_id},
                UpdateExpression="REMOVE #token",
                ConditionExpression="attribute_exists(challenge_id)",
                ExpressionAttributeNames={"#token": "token"},
            )
        except ClientError as exc:
            if _conditional_failed(exc):
                return False
            raise
        return True


__all__ = ["GSI_BY_TOKEN_SHA256", "DDBApprovalStore"]
