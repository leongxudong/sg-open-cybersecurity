# SG Open Cybersecurity

A practical, open-source cybersecurity reference implementation for Singapore organisations — starting with CSA Cyber Essentials and Cyber Trust.

**Goal:** Show how a small security team can build, operate and evidence security capabilities with self-hosted, free and open-source software wherever feasible. This is an independent community project, not a CSA product or certification service.

## Run the first security lab

[![Lab CI](https://github.com/leongxudong/sg-open-cybersecurity/actions/workflows/lab-ci.yml/badge.svg)](https://github.com/leongxudong/sg-open-cybersecurity/actions/workflows/lab-ci.yml)

See [observed validation evidence](docs/validation.md) for tested commits, outcomes and limitations. [Latest verified integration run (20 December 2026, SGT)](https://github.com/leongxudong/sg-open-cybersecurity/actions/runs/50516869378): all three jobs passed, including 30 unit tests, a publisher-signed restic backup and byte-identical restore, and an actual Wazuh synthetic authentication event linked to its matching security finding. Evidence artifacts are available from that run for 30 days.

**Wazuh SIEM (5.0.0) and restic backup/restore.** The project now includes an executable [Wazuh lab module](modules/wazuh/README.md) with localhost-only deployment, synthetic agent enrollment, indexed-event and finding assertions; and a restic recovery smoke test which verifies restored file hashes.

```bash
python3 scripts/wazuh_lab.py prepare
python3 scripts/wazuh_lab.py up
python3 scripts/wazuh_lab.py demo
```

Run on a dedicated Linux VM using the prerequisites in the module guide. See [CI results and synthetic artifacts](https://github.com/leongxudong/sg-open-cybersecurity/actions/workflows/lab-ci.yml) for observed execution outcomes; tests must pass before the module can be described as lab-validated.

## Start here

| Framework / resource | What you will find |
|---|---|
| [Cyber Essentials (2025)](docs/cyber-essentials.md) | 9 areas, tool mappings and example evidence |
| [Cyber Trust (2025)](docs/cyber-trust.md) | 22 areas, classical tier progression and example evidence |
| [Tool catalogue](docs/tool-catalogue.md) | 49 candidate tools, upstream projects, licenses and limitations |
| [Gap register](docs/gap-register.md) | 6 deferred capability gaps, interim mitigations and exit criteria |
| [Architecture and roadmap](docs/architecture.md) | Proposed stack, deployment order and test milestones |
| [Cloud, OT and AI](docs/technology-pillars.md) | Scope-specific extensions |
| [Evidence template](templates/control-evidence.md) | Record implementation and operating effectiveness |

## Proposed core stack

| Capability | First-choice candidate |
|---|---|
| Governance and risk | CISO Assistant Community |
| Asset management | GLPI + osquery |
| SIEM and endpoint telemetry | Wazuh |
| Vulnerability management | Greenbone Community + DefectDojo |
| Identity and privileged access | Keycloak + JumpServer Community |
| Firewall and network detection | OPNsense + Suricata |
| Hardening and patch orchestration | Ansible + OpenSCAP |
| Incident management and automation | DFIR-IRIS + Shuffle |
| Backup and recovery | restic |
| Awareness | Moodle + Gophish |

## Download the latest candidate versions

With Python 3.10+ and Git installed:

```bash
git clone https://github.com/leongxudong/sg-open-cybersecurity.git
cd sg-open-cybersecurity
python3 scripts/sgcyber.py download --all
```

This attempts all 49 upstream **source archives**, selecting published stable releases where available, with numeric tag fallback explicitly marked for review. It does not install or execute them. Use `download --core`, `download --tool wazuh`, `update --all` or `verify` to select tools, check updates and validate local archives. The version manifest is stored in an ignored local workspace.

[Deployment guide](docs/deployment.md): CLI commands, source rollback, signed restic binary staging, official Wazuh Docker preparation and planned core deployment. Full core installation is not yet available; deploy the individual Wazuh and restic modules first.

## Status

Initial catalogue, source acquisition CLI, restic recovery test, and Wazuh SIEM lab module. CI runs unit tests plus real upstream acquisition, recovery and SIEM checks. Review the latest successful run and exact scope before making any lab-validation claim. Production deployment, cross-tool integration and certification assessment are not established. A tool mapping does **not** demonstrate that any requirement is satisfied. Free software licenses do not eliminate hardware, hosting, storage, service, maintenance, audit or staffing costs.

The immediate next work is to build reproducible, version-pinned lab modules one by one and capture tests, configuration and operating evidence. Begin with [vulnerability management](playbooks/vulnerability-management.md) and [security monitoring](playbooks/security-monitoring.md). ISO/IEC 27001 and NIST crosswalks are later work.

## Source and scope

The mapping is original project shorthand, not the full normative requirements. Use the official CSA [Cyber Essentials](https://www.csa.gov.sg/our-programmes/support-for-enterprises/sg-cyber-safe-programme/cybersecurity-certification-for-organisations/cyber-essentials/certification-for-the-cyber-essentials-mark/) and [Cyber Trust](https://www.csa.gov.sg/our-programmes/support-for-enterprises/sg-cyber-safe-programme/cybersecurity-certification-for-organisations/cyber-trust/certification-for-the-cyber-trust-mark/) materials for assessment scope, requirements and current editions. Cloud, OT and AI requirements apply according to scope; the classical tier table alone is not a complete certification checklist.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for requirements for adding tools and validated implementations. The machine-readable [catalogue](catalog/) is the source data for the initial tables. Run `python3 scripts/validate_catalog.py` to check mapping integrity.

Project code and original documentation are licensed under [Apache-2.0](LICENSE). Third-party software retains its own license; nothing here relicenses upstream tools or official standards.

## Vulnerability management lab

[Greenbone + DefectDojo](modules/vulnerability/README.md): separate real DefectDojo fixture lifecycle and isolated live scanner/remediation workflows. [DefectDojo fixture lifecycle passed](https://github.com/leongxudong/sg-open-cybersecurity/actions/runs/50566292648) with 40 unit tests, authenticated API, stable finding identity and closure. [Live Greenbone scan validation](https://github.com/leongxudong/sg-open-cybersecurity/actions/runs/50566292656) failed during startup of the disposable FTP target; live scanner validation is deferred and the workflow is manual-only. Fixture data is not scanner evidence.
