# Reference architecture and delivery roadmap

Proposed self-hosted design: modular services with a common asset identity, least-privilege access, segmentation and evidence trail. The following are planned data paths, not existing integrations.

```mermaid
flowchart LR
  E[Endpoints and servers] --> W[Wazuh]
  E --> A[GLPI asset inventory]
  S[Network sensors and firewall] --> W
  V[Greenbone scanner] --> D[DefectDojo]
  A -. asset context .-> D
  W -. validated alerts .-> I[DFIR-IRIS]
  I -. approved automation .-> SH[Shuffle]
  D -. evidence .-> G[CISO Assistant]
  I -. evidence .-> G
  K[Keycloak / privileged access] -. where supported .-> W
  R[restic and isolated backup] -. protect services .-> W
  R -. protect services .-> G
```

Connect systems with documented, authenticated interfaces only once compatibility is tested. Use TLS, unique secret storage, restrictive firewall rules, time synchronization, per-service identities, role separation and backup/restore. Keep management interfaces private. Place scanning and monitoring in isolated management segments; no active scans outside explicit scope. Never publish operational logs, secrets, vulnerability reports or sensitive screenshots to this public repository.

## Build order

| Phase | Delivery | Exit criteria |
|---|---|---|
| 0 (current) | Catalogue, mappings, gaps and source acquisition CLI | Structural checks and offline acquisition tests pass; no deployment claim |
| 1 | Lab inventory, backup and Wazuh | Enrolled test endpoints, searchable test events, protected restore verified |
| 2 | Greenbone and DefectDojo | Authorized test asset scan, deduplicated finding, assigned owner, remediation and retest |
| 3 | Identity, privilege, hardening, network and IR | Test MFA, revoke access, baseline drift, segmentation, safe alert and case handling |
| 4 | Governance and audit evidence | Assigned owners, risk register, exercise records, coverage review |
| 5 | Cloud, OT and AI; deferred gaps; expanded framework mappings | Scope-specific tests and risk review; only verified claims |

Lab sizing depends on event rates, retention, endpoint count, scanner workload and backup storage; pilot individually before combining. Start with isolated VMs, synthetic data and a small authorized estate. No production system assumptions.

## Module acceptance checklist

- Supported upstream release pinned, license and edition reviewed.
- Reproducible setup, configuration, prerequisites, resources and rollback documented.
- Safe end-to-end test with expected and actual results; failure cases and coverage documented.
- Evidence artifact and redacted sample; control linkage and remaining gaps recorded.
- Patch, backup, restore, access control and operational owner defined.

A module may progress from candidate to documented, lab-tested, integrated, then operationally validated. Certification requires independent scope-specific assessment; even a lab-tested module is not proof of production compliance.

See the [deployment guide](deployment.md) for the version-aware source downloader, restic binary installer and Wazuh preparation command. Deployment and integration are still a module-by-module effort.

The Wazuh lab and restic recovery smoke test are tracked by [validation evidence](validation.md); the lab is not a complete production platform.
