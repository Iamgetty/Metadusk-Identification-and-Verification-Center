# DII production image publication record

**Recorded:** 2026-12-27  
**Publication workflow:** [Run #1314](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/actions/runs/52021986709)  
**Release ID:** `dii-prod-20261226-firstparty-01`  
**Immutable tag:** `release-dii-prod-20261226-firstparty-01`

## Published artifact

- **Registry:** `661406600284.dkr.ecr.eu-north-1.amazonaws.com/metadusk/dii-production`
- **Immutable image reference:** `661406600284.dkr.ecr.eu-north-1.amazonaws.com/metadusk/dii-production@sha256:0bc2c0bdd4ea94f0d7f5a8d4ee2e51b3567f25c99507ecb0c1e2ae3b0517a75b`
- **Source commit:** `11b74ae4b835d686d369ed095d1d4b81615dd107`
- **Region:** `eu-north-1`

## Verified workflow evidence

- DII qualification, full test suite, production Compose validation, and image build/inspection completed successfully.
- ECR Basic Scan completed. The workflow's vulnerability gate passed with zero critical/high findings. This statement does not imply that all lower-severity findings were zero.
- SPDX SBOM attestation: [GitHub attestation 87249936](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/attestations/87249936).
- SLSA build provenance attestation: [GitHub attestation 87249946](https://github.com/Iamgetty/Metadusk-Identification-and-Verification-Center/attestations/87249946).
- Sigstore transparency entries: [SBOM Rekor entry](https://search.sigstore.dev?logIndex=4594904144) and [provenance Rekor entry](https://search.sigstore.dev?logIndex=4594904316).

## Scope and release interpretation

This record proves image publication and the workflow checks listed above. It does **not** prove that any of the eight storage/identity-authority profiles has independently passed its complete production qualification matrix. In particular, the currently documented first-party production Compose and qualification path selects customer-owned PostgreSQL; it is not evidence of first-party standalone/no-database parity or MIS qualification.

No production host pull, container recreation, deployment, customer database connection, schema migration, secret/key change, VPC service change, Worker binding, route/DNS/traffic change, or MTS/TradeMate mutation is recorded by this publication. Deployment is a separate, explicitly authorized operation for this exact digest and a separately qualified selected profile.

## Next controlled steps

1. Complete the selected first-party storage/state profile implementation and its real-provider qualification. Do not assume the PostgreSQL-specific installer is suitable for standalone or MIS.
2. Prepare customer-owned inputs only through the approved secret/configuration process; never put database credentials, CA private material, tokens, or key material in GitHub documentation or chat.
3. Run the guarded deployment helper in `--check` mode only after the exact profile's approved configuration is installed.
4. Obtain separate explicit deployment approval for this exact digest before any image pull or production mutation.
5. Keep VPC Service, Worker binding, route, DNS and traffic cutover as distinct controlled operations.

This is an evidence record, not a deployment authorization.
