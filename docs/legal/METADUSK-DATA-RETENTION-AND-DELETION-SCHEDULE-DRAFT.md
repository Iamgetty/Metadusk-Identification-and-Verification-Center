# Metadusk Data Retention and Deletion Schedule — Review Draft

**Status:** Internal control draft; periods require operational and legal approval  
**Version:** 0.1

> This schedule intentionally does not invent retention periods. Owners must measure actual system behaviour, identify legal requirements and approve a period before this schedule is used as a customer or public commitment.

## 1. Principles

Metadusk will retain personal data only for an identified purpose and for the shortest period reasonably necessary, subject to legal obligations, security needs, contractual instructions and legal holds. Each data category must have an owner, source system, retention trigger, approved period, deletion method and evidence.

Customer-controlled deployments and Metadusk-operated services must be assessed separately. A customer's own database, identity provider, metadata store, logs and backups remain under the customer's control. MTS customer-installed runtime is designed to be transient and not retain customer identities, credentials, sessions, evidence or verification results; actual deployed configuration must be verified.

## 2. Retention register

| Data category | System / owner | Purpose | Retention trigger | Approved period | Deletion / expiry method | Evidence |
|---|---|---|---|---|---|---|
| Account and profile data | [DII owner/system] | Account operation | Account closure / contract end | **TBD** | [Verified deletion workflow] | [Test/log] |
| Authentication and session data | [DII/customer authority] | Authentication/security | Session expiry/revocation | **TBD** | [Expiry/revocation] | [Test] |
| MFA and recovery artefacts | [Customer authority] | Account security | Completion/expiry | **TBD** | [Customer-controlled deletion] | [Conformance evidence] |
| Organisation/application metadata | [Customer store] | Tenant administration | Contract end/deletion request | **TBD** | [Customer-controlled deletion] | [Test] |
| Identity documents and biometric evidence | [MTS/provider/customer] | Explicit verification purpose | Workflow completion / provider policy | **TBD — high-risk approval required** | [Provider/customer deletion] | [Provider evidence] |
| Verification status/reference | [MTS/customer] | Verification outcome | Purpose expiry / contract end | **TBD** | [Verified deletion] | [Test] |
| Security and audit logs | [System owner] | Security/accountability | Log creation | **TBD** | [Rotation/secure purge] | [Config/test] |
| Support tickets and correspondence | [Support system] | Support/legal record | Ticket closure | **TBD** | [System deletion] | [Test] |
| Billing and tax records | [Finance entity/system] | Accounting/legal | Statutory trigger | **TBD — jurisdiction-specific** | [Finance retention process] | [Policy] |
| Backups and snapshots | [Infrastructure owner] | Recovery | Backup creation | **TBD** | [Expiry/crypto-erasure] | [Backup policy/test] |
| Cookie/consent records | [Web product owner] | Consent/accountability | Consent event | **TBD** | [Expiry/deletion] | [Test] |
| Incident/legal-hold records | [Security/legal] | Investigation/claims | Incident closure/legal hold release | **TBD** | [Controlled release and purge] | [Case record] |

## 3. Deletion workflow

1. Authenticate and record the request or approved retention trigger.
2. Determine the relevant controller, processor and system owners.
3. Identify primary records, replicas, exports, logs, providers and backups.
4. Check legal holds, statutory obligations and customer instructions.
5. Execute deletion, return or irreversible de-identification using approved methods.
6. Record completion, exceptions, date, system and responsible owner without retaining unnecessary personal data.
7. Obtain provider/customer confirmations where required.
8. Verify backup expiry and prevent restored backups from reintroducing deleted records, using replayed deletion instructions where appropriate.

## 4. Exceptions

Data may be retained where required by law, necessary to establish or defend legal claims, or otherwise lawfully permitted. Exceptions must be documented, access-restricted, reviewed periodically and deleted when the basis ends. A legal hold must identify its authority, scope, owner and release condition.

## 5. Approval gates

No period becomes a public commitment until:
- the system owner confirms actual storage and deletion behaviour;
- the privacy/legal owner identifies applicable statutory and contractual obligations;
- providers and subprocessors confirm their own retention/deletion terms;
- backup and log expiry are tested;
- customer and central-service deployments are distinguished; and
- the schedule is approved by the accountable business owner and qualified counsel.
