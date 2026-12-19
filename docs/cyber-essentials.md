# Cyber Essentials (2025)

Source: CSA [Cyber Essentials, second edition (April 2025)](https://isomer-user-content.by.gov.sg/36/47c6066b-71a7-449f-82e0-e8cf10ee126f/cyber-essentials-v202504.pdf), Table 1 and Annex A. Check the current official document before assessing. Area names below are abbreviated project descriptions and not a reproduction of the full requirements.

All rows are **mapped-only**. Capability fit describes candidate tooling, not compliance: strong = substantial technical support; partial = important limitations; manual = primarily people/process. Evidence examples are suggestions, not an exhaustive certification checklist.

| Ref | Area (project shorthand) | Category | Candidate tools | Capability fit | Example evidence | Limitations |
|---|---|---|---|---|---|---|
| A.1 | People security awareness | Assets | [Moodle](https://github.com/moodle/moodle), [Gophish](https://github.com/gophish/gophish) | partial | Training roster, completion and follow-up | Training and approved simulations must be operated by people. |
| A.2 | Hardware and software inventory | Assets | [GLPI](https://github.com/glpi-project/glpi), [osquery](https://github.com/osquery/osquery), [NetBox](https://github.com/netbox-community/netbox) | strong | Reconciled inventory and owner assignments | Unmanaged assets require discovery and reconciliation. |
| A.3 | Data identification and protection | Assets | [OpenMetadata](https://github.com/open-metadata/OpenMetadata), [Cryptomator](https://github.com/cryptomator/cryptomator), [Nextcloud Server](https://github.com/nextcloud/server) | partial | Data register, classification and encryption test | Classification, privacy and DLP remain incomplete. |
| A.4 | Malware protection | Secure/protect | [ClamAV](https://github.com/Cisco-Talos/clamav), [Wazuh](https://github.com/wazuh/wazuh), [Rspamd](https://github.com/rspamd/rspamd) | partial | Coverage report and safe malware detection test | Enterprise endpoint prevention is a deferred gap. |
| A.5 | Access control | Secure/protect | [Keycloak](https://github.com/keycloak/keycloak), [Samba AD](https://github.com/samba-team/samba), [Vaultwarden](https://github.com/dani-garcia/vaultwarden) | strong | Access review, MFA test and offboarding evidence | All in-scope systems and privileged access require review. |
| A.6 | Secure configuration | Secure/protect | [Ansible Core](https://github.com/ansible/ansible), [OpenSCAP](https://github.com/OpenSCAP/openscap), [Wazuh](https://github.com/wazuh/wazuh) | strong | Baseline, configuration assessment and remediation | Supported profiles and change approval required. |
| A.7 | Software updates | Update | [Ansible Core](https://github.com/ansible/ansible), [GLPI](https://github.com/glpi-project/glpi), [Greenbone Community Edition / OpenVAS](https://github.com/greenbone/openvas-scanner) | partial | Patch inventory, exceptions and rescan results | Native OS and third-party patch delivery vary. |
| A.8 | Backup | Backup | [restic](https://github.com/restic/restic), [BorgBackup](https://github.com/borgbackup/borg), [Proxmox Backup Server](https://pbs.proxmox.com/) | strong | Backup logs and successful isolated restore test | Independent copies and restore ownership required. |
| A.9 | Incident response | Respond | [DFIR-IRIS](https://github.com/dfir-iris/iris-web), [Wazuh](https://github.com/wazuh/wazuh), [Shuffle](https://github.com/Shuffle/Shuffle) | strong | Runbook, exercise and incident case records | Escalation and response staffing required. |

## Use
Review each requirement in the current official document against actual scope; assign a control owner, deploy appropriate safeguards, verify coverage and preserve evidence. Assess technology-specific requirements in [Cloud, OT and AI](technology-pillars.md); register gaps and exceptions. See [gap register](gap-register.md).
