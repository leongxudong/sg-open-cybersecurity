# Deferred capability gaps

The six priority gaps are deliberately deferred for research and validation. Interim controls reduce risk but are not equivalent replacements. The organisation remains responsible for risk treatment and acceptance, and controls with coverage gaps may fail assessment.

| ID | Gap | Affected mapping references | Interim mitigation | Exit criteria |
|---|---|---|---|---|
| G01 | Enterprise DLP | CE:A.3, CT:B.9 | Classify data, encrypt files, minimize access and restrict external sharing. | Test enforceable endpoint, email, cloud and removable-media data policies for the actual scope. |
| G02 | Cross-platform MDM/UEM | CT:B.11, CE:A.6, CT:B.12 | Pilot Fleet Free and Headwind for supported devices; document uncovered platforms. | Validate enrollment, policy enforcement, remote actions and device compliance across platforms. |
| G03 | Endpoint malware prevention | CE:A.4, CT:B.13 | Use ClamAV for applicable file scanning, Wazuh for telemetry and existing platform protection where available; separate non-FOSS dependencies. | Demonstrate preventive blocking, tamper protection, alerting and response across in-scope OSs. |
| G04 | CASB / shadow IT and AI | CE:A.3, CT:B.9, CT:B.16 | Maintain approved service lists; use DNS/proxy metadata and identity controls where lawful. | Validate SaaS discovery, contextual policy enforcement and data protection across actual services. |
| G05 | Unified patching | CE:A.7, CT:B.12, CT:B.18 | Use Ansible and platform-native updates with asset-level exceptions and verified rescans. | Demonstrate complete OS, firmware and third-party patch coverage with rollback and reporting. |
| G06 | 24/7 detection and response staffing | CE:A.9, CT:B.16, CT:B.21 | Define monitored hours, alert escalation and named incident contacts. | Demonstrate staffed coverage, tested escalation and response service levels based on risk. |

All six are open, high-priority and deferred. Governance, physical safeguards, independent assurance, supplier reviews and business continuity also involve manual or organisational work; see each framework table. No risk has been accepted by this project.
