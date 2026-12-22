"""Download logging for packages.vindicara.io, without recording who downloaded.

CloudFront delivers one JSON line per request to a CloudWatch log group. The
field list is the privacy boundary: no client IP address, forwarded address,
cookie, referrer or query string is ever delivered, so the log can count
downloads by version, installer and country but cannot identify a person.
``scripts/release/install_counts.py`` turns the log into install counts.
"""

from aws_cdk import RemovalPolicy, Stack
from aws_cdk import aws_cloudfront as cloudfront
from aws_cdk import aws_iam as iam
from aws_cdk import aws_logs as logs
from constructs import Construct

LOG_GROUP = "/vindicara/packages/downloads"
RECORD_FIELDS = [
    "date",
    "time",
    "cs-method",
    "cs-uri-stem",
    "sc-status",
    "cs(User-Agent)",
    "c-country",
]


class PackageDownloadLogs(Construct):
    """Log group plus the CloudFront access-log delivery that fills it."""

    def __init__(self, scope: Construct, construct_id: str, *, distribution: cloudfront.Distribution) -> None:
        super().__init__(scope, construct_id)
        stack = Stack.of(self)

        self.log_group = logs.LogGroup(
            self,
            "Downloads",
            log_group_name=LOG_GROUP,
            retention=logs.RetentionDays.THIRTEEN_MONTHS,
            removal_policy=RemovalPolicy.RETAIN,
        )
        policy = self.log_group.add_to_resource_policy(
            iam.PolicyStatement(
                principals=[iam.ServicePrincipal("delivery.logs.amazonaws.com")],
                actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                resources=[f"{self.log_group.log_group_arn}"],
                conditions={
                    "StringEquals": {"aws:SourceAccount": stack.account},
                    "ArnLike": {"aws:SourceArn": f"arn:aws:logs:{stack.region}:{stack.account}:*"},
                },
            )
        )

        source = logs.CfnDeliverySource(
            self,
            "Source",
            name="vindicara-packages-access",
            log_type="ACCESS_LOGS",
            resource_arn=f"arn:aws:cloudfront::{stack.account}:distribution/{distribution.distribution_id}",
        )
        destination = logs.CfnDeliveryDestination(
            self,
            "Destination",
            name="vindicara-packages-downloads",
            destination_resource_arn=f"arn:aws:logs:{stack.region}:{stack.account}:log-group:{LOG_GROUP}",
            output_format="json",
        )
        destination.node.add_dependency(self.log_group)
        delivery = logs.CfnDelivery(
            self,
            "Delivery",
            delivery_source_name=source.name,
            delivery_destination_arn=destination.attr_arn,
            record_fields=RECORD_FIELDS,
        )
        delivery.node.add_dependency(source)
        if policy.policy_dependable is not None:
            delivery.node.add_dependency(policy.policy_dependable)
