# Scope-specific technology extensions

Cyber Essentials and Cyber Trust (2025) include treatment of cloud, operational technology and AI. Review official scope and applicability before selecting controls. These are candidate supporting tools, not a requirement-by-requirement mapping.

| Pillar | Candidate tools | Key limitations |
|---|---|---|
| Cloud | Prowler, Trivy, Kyverno, OPA | Provider-specific responsibilities, identity controls, remediation and potential cloud charges; posture tools do not provide full CASB |
| OT | Zeek, Suricata, GLPI | Prefer passive and approved collection; safety, engineering review, availability requirements and vendor-supported change windows take precedence |
| AI | AI Verify, garak, Gitleaks | Governance, model/vendor review, privacy, authorization and human evaluation remain necessary; model/API use may incur costs |

Never run active tests against industrial systems or AI services without explicit scope and authorization, and approved safe change windows for OT. Record non-applicability justification rather than treating omitted pillars as compliant.
