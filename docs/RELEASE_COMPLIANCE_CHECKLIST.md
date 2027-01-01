# Release and legal compliance checklist

**Review date:** 2 January 2027  
**Scope:** NEXUS Security Windows desktop application. This is an engineering checklist, not a legal opinion or a declaration of conformity.

## Current product facts

- Windows desktop WPF application targeting .NET 10 / Windows x64.
- Local-first: scans, reports, quarantine, process inventory and event-log review are performed on the user's PC.
- The current app does not intentionally upload reports or telemetry.
- Local records can contain personal data: Windows account names in paths, process and application names, file paths, SIDs, event-log messages and diagnostic exception details.
- NEXUS AV is an early independent scanner, not a certified antivirus or a guaranteed endpoint-protection product.
- Microsoft Defender integration has been removed. The product must not claim to scan through or depend on Defender.

## EU data protection (GDPR), if applicable

- [ ] Publish a privacy notice explaining exactly what the app reads, stores, exports and does not transmit.
- [ ] Explain that local event logs, process metadata, paths, SIDs and exception messages may contain personal data.
- [ ] Document purposes, lawful basis where the developer is a controller, retention periods, access/deletion controls and contact details.
- [ ] Keep collection purpose-limited and data-minimised; do not collect document contents, credentials, command lines or telemetry by default.
- [ ] Provide clear user control before exporting or sharing reports; inspect exported data for personal information.
- [ ] Define retention and deletion behaviour for audit logs, error logs, quarantine metadata and exported reports.
- [ ] If telemetry, cloud signature feeds, crash uploads, account services or remote support uploads are added, perform a fresh GDPR role/lawful-basis/notice/security assessment before release.

GDPR duties depend on who determines the purposes and means of processing and whether personal data is processed in the developer's activities. Local-only processing with no developer access is materially different from collecting telemetry or support uploads; do not assume the same legal role in both cases.

## EU Cyber Resilience Act (CRA), if the product is placed on the EU market

- [ ] Determine whether the distribution model makes the publisher a manufacturer of a product with digital elements and whether any open-source exemption or special rule applies.
- [ ] Record a product cybersecurity risk assessment and a component/dependency inventory.
- [ ] Establish a vulnerability intake address, triage process, security update process and supported-period policy.
- [ ] Keep a software bill of materials (SBOM) and track vulnerabilities in direct and transitive dependencies.
- [ ] Define a secure update and release process, verify update authenticity and preserve rollback/recovery.
- [ ] Prepare an incident/vulnerability reporting process. CRA reporting obligations have applied since 11 September 2026; the main CRA requirements apply from 11 December 2027. Check the exact scope and reporting duties for the actual publisher and distribution model before placing the product on the market.
- [ ] Keep evidence of testing, risk decisions, fixes, release artifacts and support-period commitments.

## Software distribution and consumer-facing claims

- [ ] Add a product licence/EULA and identify the legal publisher/contact.
- [ ] Add third-party notices and verify licences for all bundled code, test dependencies, fonts, icons, images and installer tooling.
- [ ] Do not claim certification, complete malware detection, guaranteed removal, kernel protection or real-time blocking.
- [ ] Clearly document supported Windows versions, architecture, minimum requirements, known limitations and uninstall behaviour.
- [ ] Publish a support/update policy and a vulnerability disclosure channel.
- [ ] Sign the application and installer with a real publisher certificate before public distribution; publish SHA-256 hashes and a release manifest.
- [ ] Test install, upgrade, uninstall, data retention and recovery on clean supported Windows installations.
- [ ] Review accessibility, keyboard navigation, scaling, contrast and readable error messages.
- [ ] Assess German/EU consumer, product-liability, trademark and marketing rules for the chosen commercial or non-commercial distribution model.

## Current blockers before public release

| Item | Current state |
|---|---|
| Privacy notice | Not present in repository |
| EULA / product licence | Not present in repository |
| Third-party notices / SBOM | Not verified |
| Publisher contact and vulnerability disclosure | Not verified |
| Authenticode release signing | No production certificate configured |
| CRA scope and reporting process | Not assessed for final distribution model |
| Windows install/upgrade/uninstall validation | Not yet run |
| Accessibility review | Not yet run |
| Build, tests and runtime verification | Pending after code audit |

## Official references

- GDPR Regulation (EU) 2016/679, especially Articles 5, 6, 24 and 25: https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/
- European Commission, GDPR principles: https://commission.europa.eu/law/law-topic/data-protection/information-business-and-organisations/principles-gdpr_en
- Cyber Resilience Act (EU) 2024/2847: https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32024R2847
- European Commission, CRA reporting obligations: https://digital-strategy.ec.europa.eu/en/policies/cra-reporting

**Important:** this checklist does not certify legal compliance. Applicability depends on publisher identity, business model, distribution method, target markets and the actual data flows. Obtain jurisdiction-specific legal review before public/commercial release.
