"""packages.vindicara.io: Vindicara's own Python package index.

Project AIR releases are published here instead of PyPI. The index is static:
a private bucket holds ``files/<project>/<filename>`` (wheels, sdists and their
``.sigstore.json`` bundles) and ``simple/`` pages built by
``scripts/release/simple_index.py``; CloudFront serves it on packages.vindicara.io.
``functions/package_index_router.js`` answers our own projects and redirects
every other project to the public index, so one ``--index-url`` installs AIR and
its dependencies with no dependency-confusion path.

Releases come only from ``.github/workflows/release-projectair.yml`` through a
GitHub OIDC role limited to the ``package-release`` environment. The role can
add and read objects and invalidate the cache; it cannot delete, and the bucket
is versioned, so a published file can never silently disappear.

Lives in us-east-1 because CloudFront certificates must. The hosted zone ID is
passed in from the us-west-2 lookup (``SiteServerStack``) so this stack adds no
new context lookup to CI synth.
"""

import json
from pathlib import Path

from aws_cdk import CfnOutput, Duration, Environment, RemovalPolicy, Stack
from aws_cdk import aws_certificatemanager as acm
from aws_cdk import aws_cloudfront as cloudfront
from aws_cdk import aws_cloudfront_origins as origins
from aws_cdk import aws_iam as iam
from aws_cdk import aws_route53 as route53
from aws_cdk import aws_route53_targets as targets
from aws_cdk import aws_s3 as s3
from constructs import Construct

from vindicara.infra.stacks.package_download_logs import PackageDownloadLogs

DOMAIN = "vindicara.io"
HOST = f"packages.{DOMAIN}"
OWN_PROJECTS = ["projectair"]
GITHUB_ORG = "vindicara-inc"
GITHUB_REPO = "projectair"
RELEASE_ENVIRONMENT = "package-release"
ROUTER_SOURCE = Path(__file__).resolve().parent.parent / "functions" / "package_index_router.js"


def router_code() -> str:
    """The viewer-request router with our project list filled in."""
    return ROUTER_SOURCE.read_text(encoding="utf-8").replace("__OWN_PROJECTS__", json.dumps(OWN_PROJECTS))


class PackageIndexStack(Stack):
    """Static package index on packages.vindicara.io."""

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        hosted_zone_id: str,
        env: Environment | None = None,
    ) -> None:
        super().__init__(scope, construct_id, env=env)

        zone = route53.HostedZone.from_hosted_zone_attributes(
            self, "Zone", hosted_zone_id=hosted_zone_id, zone_name=DOMAIN
        )

        bucket = s3.Bucket(
            self,
            "PackagesBucket",
            bucket_name=f"vindicara-packages-{self.account}",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            versioned=True,
            removal_policy=RemovalPolicy.RETAIN,
        )

        certificate = acm.Certificate(
            self,
            "PackagesCertificate",
            domain_name=HOST,
            validation=acm.CertificateValidation.from_dns(zone),
        )

        router = cloudfront.Function(
            self,
            "PackagesRouter",
            code=cloudfront.FunctionCode.from_inline(router_code()),
            comment="Serve Vindicara projects, send other projects to the public index, add index.html.",
        )

        headers = cloudfront.ResponseHeadersPolicy(
            self,
            "PackagesHeaders",
            response_headers_policy_name=f"vindicara-packages-{self.account}",
            comment="HSTS, nosniff, frame and referrer policy for packages.vindicara.io.",
            security_headers_behavior=cloudfront.ResponseSecurityHeadersBehavior(
                content_type_options=cloudfront.ResponseHeadersContentTypeOptions(override=True),
                frame_options=cloudfront.ResponseHeadersFrameOptions(
                    frame_option=cloudfront.HeadersFrameOption.DENY, override=True
                ),
                referrer_policy=cloudfront.ResponseHeadersReferrerPolicy(
                    referrer_policy=cloudfront.HeadersReferrerPolicy.NO_REFERRER, override=True
                ),
                strict_transport_security=cloudfront.ResponseHeadersStrictTransportSecurity(
                    access_control_max_age=Duration.days(730), include_subdomains=False, override=True
                ),
            ),
            remove_headers=["Server"],
        )

        distribution = cloudfront.Distribution(
            self,
            "PackagesDistribution",
            domain_names=[HOST],
            certificate=certificate,
            comment="packages.vindicara.io package index",
            default_behavior=cloudfront.BehaviorOptions(
                origin=origins.S3BucketOrigin.with_origin_access_control(bucket),
                viewer_protocol_policy=cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
                allowed_methods=cloudfront.AllowedMethods.ALLOW_GET_HEAD,
                cached_methods=cloudfront.CachedMethods.CACHE_GET_HEAD,
                cache_policy=cloudfront.CachePolicy.CACHING_OPTIMIZED,
                compress=True,
                response_headers_policy=headers,
                function_associations=[
                    cloudfront.FunctionAssociation(
                        function=router, event_type=cloudfront.FunctionEventType.VIEWER_REQUEST
                    )
                ],
            ),
            minimum_protocol_version=cloudfront.SecurityPolicyProtocol.TLS_V1_2_2021,
            price_class=cloudfront.PriceClass.PRICE_CLASS_ALL,
        )

        PackageDownloadLogs(self, "DownloadLogs", distribution=distribution)

        target = route53.RecordTarget.from_alias(targets.CloudFrontTarget(distribution))
        route53.ARecord(self, "PackagesA", zone=zone, record_name=HOST, target=target)
        route53.AaaaRecord(self, "PackagesAaaa", zone=zone, record_name=HOST, target=target)

        publisher = iam.Role(
            self,
            "PackagesPublishRole",
            description="GitHub Actions publishes projectair releases to packages.vindicara.io.",
            max_session_duration=Duration.hours(1),
            assumed_by=iam.WebIdentityPrincipal(
                f"arn:aws:iam::{self.account}:oidc-provider/token.actions.githubusercontent.com",
                conditions={
                    "StringEquals": {
                        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                        "token.actions.githubusercontent.com:sub": (
                            f"repo:{GITHUB_ORG}/{GITHUB_REPO}:environment:{RELEASE_ENVIRONMENT}"
                        ),
                    }
                },
            ),
        )
        publisher.add_to_policy(iam.PolicyStatement(actions=["s3:ListBucket"], resources=[bucket.bucket_arn]))
        publisher.add_to_policy(
            iam.PolicyStatement(actions=["s3:GetObject", "s3:PutObject"], resources=[bucket.arn_for_objects("*")])
        )
        publisher.add_to_policy(
            iam.PolicyStatement(
                actions=["cloudfront:CreateInvalidation"],
                resources=[f"arn:aws:cloudfront::{self.account}:distribution/{distribution.distribution_id}"],
            )
        )

        CfnOutput(self, "IndexUrl", value=f"https://{HOST}/simple/")
        CfnOutput(self, "PackagesBucketName", value=bucket.bucket_name)
        CfnOutput(self, "PackagesDistributionId", value=distribution.distribution_id)
        CfnOutput(self, "PackagesPublishRoleArn", value=publisher.role_arn)
