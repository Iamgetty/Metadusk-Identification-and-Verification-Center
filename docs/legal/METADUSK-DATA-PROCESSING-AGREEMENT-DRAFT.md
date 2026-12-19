# Metadusk Data Processing Agreement — Review Draft

**Status:** Template for negotiation and legal review; not executed  
**Version:** 0.1  
**Effective date:** On execution with the applicable customer agreement

> Do not attach this template to a customer contract as an agreed DPA until the parties, processing details, security schedule, subprocessors, transfer mechanism and jurisdiction-specific terms are completed and approved.

## 1. Parties and precedence

This Data Processing Agreement (“DPA”) forms part of the agreement between **[verified Metadusk contracting entity and address]** (“Processor”) and **[customer legal entity and address]** (“Controller”), only where Metadusk processes Personal Data on the customer's behalf. The order form must identify the correct Metadusk entity. If Metadusk acts as an independent controller for a separate purpose, that processing is governed by the Privacy Policy and applicable controller-to-controller terms, not this DPA.

This DPA prevails over conflicting terms solely concerning Processor's processing of Personal Data.

## 2. Definitions

“Data Protection Law” means applicable privacy and data-protection laws governing the Processing. “Personal Data”, “Personal Information”, “Processing”, “Controller”, “Processor”, “Data Subject”, “Personal Data Breach” and “Subprocessor” have the meanings given by applicable law. “Customer Data” means data submitted by or for Customer to the Services.

## 3. Processing instructions and purpose

Processor will process Personal Data only:
1. to provide, secure, support and maintain the Services described in the Agreement;
2. on Customer's documented lawful instructions, including instructions in the Agreement and applicable configuration; and
3. as required by applicable law, in which case Processor will notify Customer before processing unless prohibited by law.

Processor will notify Customer if, in Processor's reasonable opinion, an instruction infringes applicable Data Protection Law. Processor is not responsible for determining the lawfulness of Customer's purposes or instructions.

## 4. Processing details

The parties must complete Schedule 1. It must specify subject matter, duration, nature and purpose, categories of Data Subjects, categories of Personal Data, sensitive data, processing locations, frequency, retention/deletion and the parties' roles.

No identity document, biometric, liveness, screening or other sensitive evidence may be enabled unless the parties have documented the purpose, legal basis, safeguards, provider chain, retention and any required impact assessment.

## 5. Confidentiality and personnel

Processor will ensure persons authorised to process Personal Data are bound by appropriate confidentiality obligations and receive role-appropriate privacy and security training.

## 6. Security measures

Processor will maintain technical and organisational measures appropriate to the risk and documented in Schedule 2. Measures must be specific to the actual service and deployment. General architecture descriptions or passing CI tests are not, by themselves, proof that a customer deployment has implemented these measures.

Customer is responsible for security of customer-controlled identity providers, databases, metadata stores, signing services, endpoints, credentials, networks and user devices, as allocated in the Agreement and architecture. Neither party may shift responsibilities beyond its actual control.

## 7. Subprocessors

Customer gives **[choose: specific prior authorisation / general written authorisation]** for the subprocessors listed in Schedule 3. Processor will impose written data-protection obligations on each Subprocessor and remains responsible for its performance to the extent required by law.

For general authorisation, Processor will give advance notice of intended additions or replacements and a reasonable opportunity to object on documented data-protection grounds. The parties must agree a proportionate resolution process. Do not list a provider until its actual role, service, locations, data categories and contract status are verified.

## 8. Data Subject requests

Taking account of the nature of processing, Processor will provide reasonable assistance to enable Customer to respond to requests to exercise Data Subject rights. Processor will promptly forward requests received directly from Data Subjects where identifiable and will not respond except on Customer's documented instructions or where required by law.

## 9. Security incidents

Processor will notify Customer without undue delay after becoming aware of a Personal Data Breach affecting Customer Personal Data. The notice will include information reasonably available to help Customer meet its legal obligations and will be supplemented as investigation progresses. The parties must insert an operational notification channel and escalation contacts in Schedule 4. No fixed notification period is promised here until operational capability and governing law are confirmed.

## 10. DPIAs and regulator consultation

Processor will provide reasonable assistance with data-protection impact assessments and prior consultations, taking into account the nature of processing and information available to Processor. Customer remains responsible for its assessment and regulatory engagement unless law provides otherwise.

## 11. International transfers

Processor will not transfer Personal Data internationally except as permitted by applicable Data Protection Law and the transfer mechanism completed in Schedule 5. The parties must identify exporter/importer, destination countries, transfer mechanism, supplementary measures and any required transfer assessment. No transfer mechanism is presumed by this template.

## 12. Audit and compliance information

Processor will make available information reasonably necessary to demonstrate compliance and permit audits in accordance with Schedule 6, subject to confidentiality, security, frequency, scope, notice and protection of other customers. Independent reports may be used where appropriate. This clause does not claim that Metadusk holds a certification or audit report.

## 13. Return and deletion

At the end of the Services, Processor will, at Customer's choice and subject to technical feasibility and law, return or delete Customer Personal Data and delete existing copies, except where retention is required by law. The parties must specify export format, timing, deletion window, backup expiry and any legal hold in Schedule 7. Customer-controlled systems remain Customer's responsibility.

## 14. Liability

Liability, indemnities and financial caps are governed by the Agreement and applicable law. **[ACTION REQUIRED: counsel to align this DPA with the negotiated master agreement and mandatory statutory liabilities.]**

## 15. Term and governing law

This DPA begins when the Agreement becomes effective and continues while Processor processes Customer Personal Data. Governing law and forum follow the Agreement, subject to mandatory Data Protection Law.

## 16. Signatures

**Customer:** [Legal name]  
By: [Name / title]  
Date: [Date]

**Metadusk:** [Verified contracting entity]  
By: [Name / title]  
Date: [Date]

---

## Schedule 1 — Processing description

| Field | Complete before execution |
|---|---|
| Customer / Controller | [Legal entity, address, contact] |
| Metadusk Processor entity | [Verified legal entity, address] |
| Service(s) | [DII / MTS / exact modules] |
| Subject matter and duration | [Specific service and contract term] |
| Nature and purpose | [Operations actually enabled] |
| Data Subject categories | [Users, employees, applicants, customers, etc.] |
| Personal Data categories | [Exact fields actually processed] |
| Sensitive / special-category data | [Exact type, necessity, safeguards, or none] |
| Processing locations | [Verified regions and provider locations] |
| Retention | [Approved schedule reference and periods] |
| Customer instructions | [Order form, configuration and support channel] |

## Schedule 2 — Security measures

Complete with controls actually implemented for the contracted service: access control and least privilege; authentication and privileged access; encryption and key custody; tenant isolation; secure development and vulnerability management; logging and monitoring; backup and recovery; incident response; personnel controls; physical/environmental controls; supplier assurance; testing and change management. For each, identify owner, evidence, scope and exceptions. Do not claim a control solely because it appears on a roadmap.

## Schedule 3 — Subprocessors

| Provider | Service / purpose | Data categories | Processing locations | Role and contract status |
|---|---|---|---|---|
| [Name only after verification] | [Actual service] | [Minimum necessary] | [Verified] | [Verified] |

## Schedule 4 — Incident contacts

Customer 24/7 or monitored security contact: [Contact]  
Metadusk incident notification contact: [Monitored address / portal]  
Escalation method and backup: [Verified process]

## Schedule 5 — International transfer mechanism

Exporter: [Entity]  
Importer: [Entity]  
Destination: [Country]  
Mechanism: [Applicable adequacy decision / executed standard clauses / other lawful mechanism]  
Transfer assessment and supplementary measures: [Document reference]

## Schedule 6 — Audit

Evidence package: [Available reports / policies / technical evidence]  
Audit notice: [Agreed period]  
Frequency and scope: [Agreed terms]  
Independent assessor and costs: [Agreed terms]

## Schedule 7 — Return and deletion

Export format and period: [Agreed]  
Primary-system deletion window: [Verified]  
Backup expiry: [Verified]  
Legal hold exception: [Process]  
Deletion confirmation: [Available evidence]
