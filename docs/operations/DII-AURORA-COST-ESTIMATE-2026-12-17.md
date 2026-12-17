# DII Aurora identity-state authority — preliminary cost model

- **Prepared:** 2026-12-17
- **Region:** eu-north-1
- **Status:** Preliminary estimate only; not an approved spend limit or deployment authorization.
- **Selected database:** Aurora PostgreSQL 16.16 Serverless v2, Aurora Standard.
- **Sizing encoded in CDK:** one writer and one reader in separate AZs; 0.5–4 ACUs per instance; 35-day backup retention.

## 1. Compute estimate

The AWS Price List API for Amazon RDS, filtered to `EU (Stockholm)` and `Aurora PostgreSQL`, returned the `ServerlessV2` product with usage type `EUN1-Aurora:ServerlessV2Usage` at **USD $0.14 per ACU-hour**. AWS bills Serverless v2 capacity by ACU-hour and measures capacity per writer/reader instance.

Assuming a 730-hour month and both instances remaining at the configured minimum:

`2 instances × 0.5 ACU × 730 hours × $0.14 = $102.20/month`

If both instances remained at the configured 4-ACU maximum for the entire month:

`2 instances × 4 ACU × 730 hours × $0.14 = $817.60/month`

The second figure is a theoretical sustained-capacity compute ceiling under the configured maximum, not a forecast. Actual compute varies with measured ACU use.

## 2. Excluded from the figures above

The figures above are database compute only. They exclude:

- Aurora storage and I/O charges.
- Backup storage above the free backup-storage allowance and snapshot retention.
- RDS Data API requests, where separately charged.
- Private API Gateway execute-api interface endpoint hourly and data-processing charges across two AZs.
- API Gateway private API requests.
- State and migration Lambda invocations, duration, logs and provider framework resources.
- Secrets Manager secret storage and API requests.
- CloudWatch log ingestion and retention.
- Data transfer, taxes, support and any negotiated/private pricing.

No total monthly estimate should be presented until these dimensions are included with an expected request volume, profile/audit size, retention profile and traffic pattern.

## 3. Cost controls required before provisioning

1. Confirm whether the two-instance writer/reader HA profile is required at initial launch or whether a single writer is acceptable for a limited non-production qualification environment.
2. Confirm 0.5 ACU minimum and 4 ACU maximum per instance against expected first-year volume and latency requirements.
3. Decide whether an auto-pause profile is acceptable for non-production only. Production must not inherit auto-pause without an explicit availability decision.
4. Add AWS Budgets and cost anomaly alerts before creating the cluster.
5. Keep deletion protection and retain policies enabled; do not use automatic teardown as a cost-control mechanism for production identity state.
6. Review the complete regional estimate before any `cdk deploy`.

## 4. Sources and limitations

- AWS Aurora pricing: https://aws.amazon.com/rds/aurora/pricing/
- AWS Aurora Serverless v2 capacity and ACU-hour billing: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/aurora-serverless-v2.how-it-works.html
- AWS Price List API (`AmazonRDS`, `EU (Stockholm)`, `Aurora PostgreSQL`, product family `ServerlessV2`, usage type `EUN1-Aurora:ServerlessV2Usage`), queried 2026-12-17; revalidate immediately before provisioning.

This document is a reproducible compute-only estimate. It is not a complete AWS bill projection.
