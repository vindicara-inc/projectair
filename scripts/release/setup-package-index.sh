#!/usr/bin/env bash
# One-time setup for packages.vindicara.io, the package index projectair is
# published on. Run from the repo root on a machine signed in to AWS account
# 399827112476 and to GitHub (`gh auth login` as a repo admin). Safe to re-run.
#
# 1. Deploys the VindicaraPackages stack (bucket, CloudFront, certificate, DNS,
#    and the GitHub OIDC role that only the release workflow can assume).
# 2. Creates the package-release environment, limited to projectair-v* tags.
# 3. Copies the stack outputs into that environment's variables.
#
# After it finishes, publish a release by pushing a projectair-v tag (it prints the command).
set -euo pipefail

REPO="vindicara-inc/projectair"
ENVIRONMENT="package-release"
STACK="VindicaraPackages"
export VINDICARA_AWS_ACCOUNT_ID="399827112476"

command -v cdk >/dev/null || { echo "install the CDK CLI first: npm install -g aws-cdk@2" >&2; exit 1; }
command -v gh >/dev/null || { echo "install the GitHub CLI first and run gh auth login" >&2; exit 1; }

echo "==> deploying ${STACK}"
cdk deploy "$STACK" --require-approval never

output() {
  aws cloudformation describe-stacks --region us-east-1 --stack-name "$STACK" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}

echo "==> creating the ${ENVIRONMENT} environment"
gh api -X PUT "repos/${REPO}/environments/${ENVIRONMENT}" \
  -F "deployment_branch_policy[protected_branches]=false" \
  -F "deployment_branch_policy[custom_branch_policies]=true" >/dev/null
if ! gh api "repos/${REPO}/environments/${ENVIRONMENT}/deployment-branch-policies" \
  --jq '.branch_policies[].name' | grep -qx 'projectair-v\*'; then
  gh api -X POST "repos/${REPO}/environments/${ENVIRONMENT}/deployment-branch-policies" \
    -f name='projectair-v*' -f type=tag >/dev/null
fi

echo "==> setting the environment variables"
gh variable set PACKAGES_BUCKET --repo "$REPO" --env "$ENVIRONMENT" --body "$(output PackagesBucketName)"
gh variable set PACKAGES_DISTRIBUTION_ID --repo "$REPO" --env "$ENVIRONMENT" --body "$(output PackagesDistributionId)"
gh variable set PACKAGES_PUBLISH_ROLE_ARN --repo "$REPO" --env "$ENVIRONMENT" --body "$(output PackagesPublishRoleArn)"

echo "==> done. Index: $(output IndexUrl)"
version="$(python3 -c 'import tomllib; print(tomllib.load(open("packages/projectair/pyproject.toml", "rb"))["project"]["version"])')"
echo "    Release: git tag projectair-v${version} && git push origin projectair-v${version}"
