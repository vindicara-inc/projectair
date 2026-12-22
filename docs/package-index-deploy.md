# packages.vindicara.io: the projectair package index

projectair is published on Vindicara's own package index, not PyPI. Users install with:

```bash
pip install projectair --index-url https://packages.vindicara.io/simple/
```

The index answers only for `projectair` and redirects every other project to `https://pypi.org/simple/`, so the one flag installs AIR and its dependencies, and a package named `projectair` on any other index can never be chosen instead.

## Pieces

| Piece | Where |
|---|---|
| Stack `VindicaraPackages` (us-east-1): private versioned bucket, CloudFront with the router function, ACM certificate, A and AAAA records, the publish role | `src/vindicara/infra/stacks/package_index_stack.py` |
| Router (CloudFront Function): our project served, others redirected, `index.html` added to directory paths, names normalized | `src/vindicara/infra/functions/package_index_router.js` |
| Index builder (PEP 503 pages with `#sha256=` and `data-requires-python`, plus the landing page) | `scripts/release/simple_index.py` |
| History import (1.3.1 and earlier, copied from PyPI's public JSON, kept only if the SHA-256 matches) | `scripts/release/import_history.py` |
| Download log (no IP addresses) and its report | `src/vindicara/infra/stacks/package_download_logs.py`, `scripts/release/install_counts.py` |
| Release workflow | `.github/workflows/release-projectair.yml` |
| One-time setup | `scripts/release/setup-package-index.sh` |
| Install hints the CLI and SDK print | `packages/projectair/src/airsdk/_install.py` |

Bucket layout: `files/projectair/<file>` (wheels, sdists, `.sigstore.json` bundles; uploaded with `If-None-Match: *` and `immutable` caching) and `simple/` plus `index.html` (rebuilt every release, 60 second cache, invalidated after upload).

## One-time setup

From the repo root, signed in to AWS account `399827112476` and to GitHub as a repo admin:

```bash
python3.13 -m venv .venv-infra && .venv-infra/bin/pip install -e ".[cdk]"
source .venv-infra/bin/activate
scripts/release/setup-package-index.sh
```

The script deploys `VindicaraPackages`, creates the `package-release` GitHub environment limited to `projectair-v*` tags, and stores `PACKAGES_BUCKET`, `PACKAGES_DISTRIBUTION_ID` and `PACKAGES_PUBLISH_ROLE_ARN` on that environment. The certificate validates through DNS in the `vindicara.io` zone, so the first deploy waits a few minutes for it.

The publish role trusts only `repo:vindicara-inc/projectair:environment:package-release`. It can list, read and add objects and invalidate the distribution. It cannot delete, and the bucket is versioned.

## Releasing

1. Add a section for the new version to `packages/projectair/CHANGELOG.md`, with the release date.
2. Set the same version in `packages/projectair/pyproject.toml`, `src/airsdk/__init__.py` and `src/projectair/__init__.py`.
3. Merge to `main`, then push the tag: `git tag projectair-v1.4.0 && git push origin projectair-v1.4.0`.

The workflow refuses a tag that disagrees with any of the three versions or has no changelog section. It runs ruff and the tests, builds, signs every file with Sigstore and verifies the signatures name this workflow, refuses to replace a file that is already published, rebuilds the index, installs the version from the live index in a fresh venv, and creates the GitHub Release with the changelog section, the files and their bundles. On the first run, when the bucket holds no wheels, it imports the PyPI history first.

## Checking a release

```bash
pip install sigstore
pip download projectair==1.4.0 --no-deps --index-url https://packages.vindicara.io/simple/
curl -sO https://packages.vindicara.io/files/projectair/projectair-1.4.0-py3-none-any.whl.sigstore.json
sigstore verify identity \
  --cert-identity "https://github.com/vindicara-inc/projectair/.github/workflows/release-projectair.yml@refs/tags/projectair-v1.4.0" \
  --cert-oidc-issuer https://token.actions.githubusercontent.com \
  projectair-1.4.0-py3-none-any.whl
```

## Counting installs

CloudFront writes one line per request to the CloudWatch log group `/vindicara/packages/downloads` (us-east-1, kept 13 months). The log has the date, path, status, installer and country. It does not have IP addresses, cookies or referrers, so it counts downloads, not distinct people.

```bash
.venv-air/bin/python scripts/release/install_counts.py --days 30
```

The report counts completed wheel and sdist downloads by pip, uv, poetry, pdm and pipenv. Installs that the installer marks as automated (CI) are counted separately. Counting starts when the log was switched on; earlier downloads were never recorded. A reinstall from a local cache makes no request and is not counted.

## If something goes wrong

- **A release must not be used.** Publish a fixed version. The workflow never replaces or deletes a published file, so a bad file stays installable by exact version until an admin deletes it from the bucket; the next release rebuilds the index without it.
- **The index pages look stale.** They cache for 60 seconds and are invalidated on every release. To invalidate by hand:

  ```bash
  aws cloudfront create-invalidation --paths "/simple/*" --distribution-id "$(aws cloudformation describe-stacks \
    --region us-east-1 --stack-name VindicaraPackages \
    --query "Stacks[0].Outputs[?OutputKey=='PackagesDistributionId'].OutputValue" --output text)"
  ```
- **The workflow fails at "Install from the live index".** The files are already uploaded and the index rebuilt. Re-run the job after the cache settles; it never uploads twice.
