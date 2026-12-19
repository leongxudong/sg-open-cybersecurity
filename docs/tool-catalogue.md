# Tool catalogue

These are candidates, not approved deployments or a fully verified software bill of materials. License labels are preliminary upstream indicators; before adopting, review the exact release, component licenses, dependencies, rules/data feeds, redistribution terms and free-edition boundaries. Exclude non-FOSS or paid-only features from the default implementation. Mixed-license tools such as VeraCrypt are review candidates, not approved FOSS selections. Never assume a free SaaS tier qualifies as open source.

| Tool | Capability | License / edition (provisional) | Important limits |
|---|---|---|---|
| [CISO Assistant Community](https://github.com/intuitem/ciso-assistant-community) | Governance, risk and control register | AGPL-3.0; community edition | Commercial integrations/features excluded; evidence and approvals remain manual. |
| [GLPI](https://github.com/glpi-project/glpi) | Asset inventory and service desk | GPL-3.0 | Agent coverage and reconciliation required. |
| [osquery](https://github.com/osquery/osquery) | Endpoint inventory and state queries | Apache-2.0 | Not an MDM or prevention agent. |
| [Wazuh](https://github.com/wazuh/wazuh) | SIEM, endpoint monitoring, configuration assessment | GPL-2.0; check component licenses | Not a staffed SOC or full endpoint prevention replacement. |
| [Greenbone Community Edition / OpenVAS](https://github.com/greenbone/openvas-scanner) | Vulnerability scanning | GPL family; component-specific | Community feed differs from enterprise feed; verify freshness. |
| [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) | Finding tracking and remediation workflow | BSD-3-Clause | Imports and asset normalization require setup. |
| [Keycloak](https://github.com/keycloak/keycloak) | Identity federation, SSO and MFA | Apache-2.0 | Application integration required. |
| [Samba AD](https://github.com/samba-team/samba) | Directory and domain services | GPL-3.0-or-later | Not equivalent to cloud conditional access. |
| [JumpServer Community](https://github.com/jumpserver/jumpserver) | Privileged access gateway and session controls | GPL; verify release and edition | Use supported releases; check free features against required PAM scope. |
| [OpenBao](https://github.com/openbao/openbao) | Secrets management | MPL-2.0 | Protect root credentials and recovery material. |
| [Vaultwarden](https://github.com/dani-garcia/vaultwarden) | Password vault | AGPL-3.0 | Unofficial Bitwarden-compatible server; not enterprise PAM. |
| [OPNsense](https://github.com/opnsense/core) | Firewall and network segmentation | BSD-2-Clause | Hardware, deployment and rule review required. |
| [Suricata](https://github.com/OISF/suricata) | Network IDS/IPS | GPL-2.0 | Sensor placement and signature tuning required. |
| [Zeek](https://github.com/zeek/zeek) | Network security telemetry | BSD-3-Clause | Passive monitoring; visibility depends on traffic access. |
| [PacketFence](https://github.com/inverse-inc/packetfence) | Network access control | GPL family; verify release | Requires supported network infrastructure. |
| [WireGuard](https://www.wireguard.com/) | Encrypted network tunnels | Component-specific open-source licenses | VPN is not identity-aware access management. |
| [Ansible Core](https://github.com/ansible/ansible) | Configuration and patch orchestration | GPL-3.0-or-later | Platform-native update mechanisms still required. |
| [OpenSCAP](https://github.com/OpenSCAP/openscap) | Configuration baseline assessment | LGPL-2.1 | Benchmark/profile and OS support vary. |
| [DFIR-IRIS](https://github.com/dfir-iris/iris-web) | Incident case management | LGPL-3.0 | Requires responders and documented workflow. |
| [Shuffle](https://github.com/Shuffle/Shuffle) | Security workflow automation | AGPL-3.0; verify edition | Check connectors; some external APIs cost money. |
| [Velociraptor](https://github.com/Velocidex/velociraptor) | Endpoint forensic collection | AGPL-3.0 | Limit collection scope, access and retention. |
| [restic](https://github.com/restic/restic) | Encrypted backup and restore | BSD-2-Clause | Independent storage and restore drills required. |
| [BorgBackup](https://github.com/borgbackup/borg) | Deduplicated encrypted backups | BSD-3-Clause | Ensure isolated backup credentials and offsite copies. |
| [Proxmox Backup Server](https://pbs.proxmox.com/) | Virtualization backup and recovery | AGPL-3.0; component-specific | Support subscriptions optional; separate storage required. |
| [Moodle](https://github.com/moodle/moodle) | Security awareness learning | GPL-3.0-or-later | Needs course content, completion tracking and follow-up. |
| [Gophish](https://github.com/gophish/gophish) | Authorized phishing simulations | MIT | Written authorization, safe simulations and privacy safeguards required. |
| [ClamAV](https://github.com/Cisco-Talos/clamav) | Malware file scanning | GPL-2.0 | On-access prevention is platform-dependent; not enterprise EPP. |
| [Rspamd](https://github.com/rspamd/rspamd) | Email spam and threat filtering | Apache-2.0 | Mail gateway integration and tuning required. |
| [Cryptomator](https://github.com/cryptomator/cryptomator) | File encryption | GPL-3.0; desktop | Mobile store apps may have charges; not DLP. |
| [VeraCrypt](https://github.com/veracrypt/VeraCrypt) | Volume encryption | Mixed licenses; verify suitability | License review required; not DLP or central key management. |
| [Nextcloud Server](https://github.com/nextcloud/server) | Controlled file sharing | AGPL-3.0 | Not a full CASB or DLP; enterprise apps excluded. |
| [BookStack](https://github.com/BookStackApp/BookStack) | Policy and procedural documentation | MIT | Approval and version governance must be designed. |
| [OpenProject Community](https://github.com/opf/openproject) | Project tracking | GPL-3.0; community edition | Enterprise add-ons excluded. |
| [OpenMetadata](https://github.com/open-metadata/OpenMetadata) | Data inventory and classification support | Apache-2.0 | Classification coverage varies; not DLP. |
| [NetBox](https://github.com/netbox-community/netbox) | Network infrastructure inventory | Apache-2.0 | Inventory must be reconciled with reality. |
| [Fleet Free](https://github.com/fleetdm/fleet) | Endpoint inventory and management | MIT free components; check premium boundaries | Some management, deployment and conditional access features are paid. |
| [Headwind MDM Community](https://github.com/h-mdm/hmdm-server) | Android device management | Community edition; verify release license | Android-focused; check enterprise-only policy controls. |
| [OWASP ZAP](https://github.com/zaproxy/zaproxy) | Web application security testing | Apache-2.0 | Authorized testing only; manual review required. |
| [Trivy](https://github.com/aquasecurity/trivy) | Dependency, image and configuration scanning | Apache-2.0 | Database freshness and CI configuration required. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secret scanning | MIT | Rotate exposed credentials; scan results are sensitive. |
| [Semgrep Community Edition](https://github.com/semgrep/semgrep) | Static analysis | LGPL-2.1; check rule licenses | Paid platform and rule features excluded. |
| [MISP](https://github.com/MISP/MISP) | Threat intelligence sharing | AGPL-3.0 | Validate feeds and privacy before sharing. |
| [OWASP Amass](https://github.com/owasp-amass/amass) | External asset discovery | Apache-2.0 | Scope to authorized assets; external data providers may cost. |
| [ZoneMinder](https://github.com/ZoneMinder/zoneminder) | Video surveillance recording | GPL-2.0 | Privacy, physical hardware and human response required. |
| [Prowler Open Source](https://github.com/prowler-cloud/prowler) | Cloud posture assessment | Apache-2.0 | Read-only credentials; cloud provider charges may apply. |
| [Kyverno](https://github.com/kyverno/kyverno) | Kubernetes policy enforcement | Apache-2.0 | Cluster scope and policy testing required. |
| [Open Policy Agent](https://github.com/open-policy-agent/opa) | Policy-as-code | Apache-2.0 | Enforcement integration required. |
| [AI Verify](https://github.com/aiverify-foundation/aiverify) | AI governance testing | Apache-2.0 | Check applicable test scope; not AI security certification. |
| [garak](https://github.com/NVIDIA/garak) | LLM security probing | Apache-2.0 | Authorized systems only; model API charges may apply. |

All tools: **candidate / not deployed or tested**. Select supported, pinned releases during module development. The [JSON catalogue](../catalog/tools.json) is suitable for automated crosswalks.
