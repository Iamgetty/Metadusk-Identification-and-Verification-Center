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
6. The workflow publishes an immutable `release-<release-id>` tag, captures the ECR digest, and retains the digest URI and source commit as a workflow artifact.

A release tag is immutable. Use a new release ID for each distinct artifact; do not overwrite a previously published tag.

## Release boundary

Publishing an image does **not** deploy it. The dedicated DII host remains pull-only. The production deployment helper independently requires an approved release ID and explicit deployment approval. Real customer OIDC, metadata, distributed rate-limiter and signing provider configuration must pass production preflight before deployment.

No customer secrets, Resend key, database credentials, or private signing material belong in the image or GitHub workflow variables.
