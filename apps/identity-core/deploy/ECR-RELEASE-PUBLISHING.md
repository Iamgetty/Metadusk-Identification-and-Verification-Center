# DII production image publishing

The dedicated immutable ECR repository is:

`661406600284.dkr.ecr.eu-north-1.amazonaws.com/metadusk/dii-production`

## Qualification

Every pull request touching Identity Core or this workflow runs the DII test suite, validates the production Compose configuration, builds the production Dockerfile, and checks that the image runs as the non-root `node` user and contains no provider credentials.

The production image is built from `deploy/Dockerfile.production`. It is separate from the staging Dockerfile and pins the Node 24 base image by digest. Provider credentials and customer configuration are injected at runtime; they are never build arguments or image contents.

## Publishing

Publishing is a separate, manually dispatched GitHub Actions operation from `main`:

1. Open **Actions → DII production image publisher → Run workflow**.
2. Supply a unique release ID (8–128 characters).
3. Select the exact confirmation `PUBLISH-DII-PRODUCTION-IMAGE`.
4. The workflow re-runs qualification, then assumes `MetaduskDIIProductionArtifactPublisher` through GitHub OIDC.
5. The role can publish only to `metadusk/dii-production` in `eu-north-1`; it cannot deploy, pull arbitrary repositories, or modify infrastructure.
6. The workflow publishes an immutable `release-<release-id>` tag and captures the ECR digest. It generates an SPDX SBOM from that exact image digest, then creates GitHub-signed SBOM and SLSA build-provenance attestations bound to the same image digest. The workflow summary records both attestation references.

A release tag is immutable. Use a new release ID for each distinct artifact; do not overwrite a previously published tag. The image is still built as a single-platform manifest with BuildKit provenance disabled so ECR Basic Scanning can inspect it; provenance is generated separately and cryptographically bound to the published digest. The SBOM is generated from the pushed image, not merely from the source directory.

## Release boundary

Publishing an image does **not** deploy it. The dedicated DII host remains pull-only. The production deployment helper independently requires an approved release ID and explicit deployment approval. Real customer OIDC, metadata, distributed rate-limiter and signing provider configuration must pass production preflight before deployment.

No customer secrets, Resend key, database credentials, or private signing material belong in the image or GitHub workflow variables.
