# Cyber Trust (2025)

Source: CSA [Cyber Trust, second edition (April 2025)](https://isomer-user-content.by.gov.sg/36/2cff8d23-0f79-4477-9629-377d3bccbcaf/cyber-trust-v202504.pdf), Annex B and Table 7. Verify current official materials, scope and tier before assessment. Area names below are project shorthand.

## Classical tier progression

| Tier | Cumulative classical areas |
|---|---:|
| Supporter | 10 |
| Practitioner | 13 |
| Promoter | 19 |
| Performer | 21 |
| Advocate | 22 |

Select the target tier using the organisation's cybersecurity risk profile and applicable certification requirements, not tool count. Technology pillars and requirements within each area are not captured by this count. Cyber Essentials requirements and recommendations are linked to Cyber Trust Supporter and Practitioner respectively; that relationship does not imply automatic compliance or equivalence.

All rows are **mapped-only**. Capability fit describes candidate tooling, not compliance: strong = substantial technical support; partial = important limitations; manual = primarily people/process.

| Ref | Area (project shorthand) | First classical tier | Candidate tools | Capability fit | Example evidence | Limitations |
|---|---|---|---|---|---|---|
| B.1 | Security governance | Promoter | [CISO Assistant Community](https://github.com/intuitem/ciso-assistant-community) | manual | Approved responsibilities, oversight minutes | Management accountability cannot be automated. |
| B.2 | Policy management | Promoter | [BookStack](https://github.com/BookStackApp/BookStack), [CISO Assistant Community](https://github.com/intuitem/ciso-assistant-community) | manual | Approved policies and review history | Requires management approval and adoption. |
| B.3 | Risk management | Supporter | [CISO Assistant Community](https://github.com/intuitem/ciso-assistant-community) | partial | Risk register and approved treatments | Risk identification and acceptance require human judgment. |
| B.4 | Security strategy | Advocate | [CISO Assistant Community](https://github.com/intuitem/ciso-assistant-community), [OpenProject Community](https://github.com/opf/openproject) | manual | Approved strategy, resources and progress review | Leadership decisions and funding required. |
| B.5 | Compliance management | Supporter | [CISO Assistant Community](https://github.com/intuitem/ciso-assistant-community) | partial | Obligations register and evidence review | Legal, contractual and certification assessment remains manual. |
| B.6 | Audit and assurance | Performer | [CISO Assistant Community](https://github.com/intuitem/ciso-assistant-community), [OpenSCAP](https://github.com/OpenSCAP/openscap) | partial | Audit plan, sample records and corrective actions | Independent audit and judgment required. |
| B.7 | Security awareness | Supporter | [Moodle](https://github.com/moodle/moodle), [Gophish](https://github.com/gophish/gophish) | strong | Completion and exercise evidence | Training content, approval and follow-up required. |
| B.8 | Asset management | Supporter | [GLPI](https://github.com/glpi-project/glpi), [osquery](https://github.com/osquery/osquery), [NetBox](https://github.com/netbox-community/netbox) | strong | Inventory, owners and reconciliation | Cloud and unmanaged scope may need extra collectors. |
| B.9 | Data security and privacy | Supporter | [OpenMetadata](https://github.com/open-metadata/OpenMetadata), [Cryptomator](https://github.com/cryptomator/cryptomator), [VeraCrypt](https://github.com/veracrypt/VeraCrypt), [Nextcloud Server](https://github.com/nextcloud/server) | partial | Classification, access tests and retention decisions | No comprehensive DLP or privacy governance replacement. |
| B.10 | Backup management | Supporter | [restic](https://github.com/restic/restic), [BorgBackup](https://github.com/borgbackup/borg), [Proxmox Backup Server](https://pbs.proxmox.com/) | strong | Backup schedule, protected copies and restore results | Storage and recovery environment required. |
| B.11 | BYOD management | Promoter | [Fleet Free](https://github.com/fleetdm/fleet), [Headwind MDM Community](https://github.com/h-mdm/hmdm-server) | partial | Device inventory, enrolment and compliance tests | Cross-platform enforcement and conditional access gap. |
| B.12 | System security | Supporter | [Wazuh](https://github.com/wazuh/wazuh), [Ansible Core](https://github.com/ansible/ansible), [OpenSCAP](https://github.com/OpenSCAP/openscap) | strong | Hardening assessment, patch and logging reports | System-specific configuration and patch exceptions require review. |
| B.13 | Malware protection | Supporter | [ClamAV](https://github.com/Cisco-Talos/clamav), [Wazuh](https://github.com/wazuh/wazuh), [Rspamd](https://github.com/rspamd/rspamd) | partial | Prevention/detection coverage and controlled test | Endpoint prevention and response gap. |
| B.14 | Secure development | Promoter | [OWASP ZAP](https://github.com/zaproxy/zaproxy), [Trivy](https://github.com/aquasecurity/trivy), [Gitleaks](https://github.com/gitleaks/gitleaks), [Semgrep Community Edition](https://github.com/semgrep/semgrep) | strong | CI security reports and fix verification | Design review, authorization and risk signoff remain necessary. |
| B.15 | Access management | Supporter | [Keycloak](https://github.com/keycloak/keycloak), [Samba AD](https://github.com/samba-team/samba), [OpenBao](https://github.com/openbao/openbao), [Vaultwarden](https://github.com/dani-garcia/vaultwarden), [JumpServer Community](https://github.com/jumpserver/jumpserver) | strong | MFA, account lifecycle, privilege reviews and session tests | Check application integration, PAM edition limits and admin separation. |
| B.16 | Threat monitoring | Performer | [Wazuh](https://github.com/wazuh/wazuh), [MISP](https://github.com/MISP/MISP), [Suricata](https://github.com/OISF/suricata), [Zeek](https://github.com/zeek/zeek) | strong | Log source coverage, test detection and triage records | Continuous staffing and tuning are separate. |
| B.17 | Third-party risk | Promoter | [CISO Assistant Community](https://github.com/intuitem/ciso-assistant-community), [BookStack](https://github.com/BookStackApp/BookStack) | partial | Supplier assessments and contractual reviews | Vendor evidence, negotiations and acceptance remain manual. |
| B.18 | Vulnerability assessment | Promoter | [Greenbone Community Edition / OpenVAS](https://github.com/greenbone/openvas-scanner), [OWASP ZAP](https://github.com/zaproxy/zaproxy), [DefectDojo](https://github.com/DefectDojo/django-DefectDojo), [OWASP Amass](https://github.com/owasp-amass/amass) | strong | Authorized scan, prioritized findings, retest | Qualified penetration testing where required and remediation ownership. |
| B.19 | Physical and environmental security | Practitioner | [ZoneMinder](https://github.com/ZoneMinder/zoneminder), [GLPI](https://github.com/glpi-project/glpi) | manual | Physical access, inspection and environmental records | Facilities, locks and controls require site work. |
| B.20 | Network security | Practitioner | [OPNsense](https://github.com/opnsense/core), [Suricata](https://github.com/OISF/suricata), [PacketFence](https://github.com/inverse-inc/packetfence), [WireGuard](https://www.wireguard.com/) | strong | Network diagram, segmentation test and rule review | Hardware, boundaries and approved change controls required. |
| B.21 | Incident management | Supporter | [DFIR-IRIS](https://github.com/dfir-iris/iris-web), [Shuffle](https://github.com/Shuffle/Shuffle), [Velociraptor](https://github.com/Velocidex/velociraptor), [Wazuh](https://github.com/wazuh/wazuh) | strong | Incident procedures, exercises and case evidence | Human triage, notifications and response are required. |
| B.22 | Continuity and recovery | Practitioner | [restic](https://github.com/restic/restic), [Proxmox Backup Server](https://pbs.proxmox.com/), [BookStack](https://github.com/BookStackApp/BookStack) | partial | Recovery objectives, exercise report and corrective actions | Business continuity and failover decisions require business owners. |

## Evidence

Document scope, ownership, planned and actual controls, implementation records, operating history, tests, exceptions and approval. Build an operating evidence history (the official Cyber Trust document discusses implementation and effectiveness evidence over a period of approximately three months); confirm assessment expectations with the current certification body. See the [evidence template](../templates/control-evidence.md).

See [technology pillars](technology-pillars.md) and the [gap register](gap-register.md).
