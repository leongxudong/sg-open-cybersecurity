# Wazuh SIEM lab

Deploy the real upstream single-node Wazuh 5.0.0 stack with manager, indexer and dashboard, plus an isolated test agent. This release is pinned by commit and container version in `lock.json`; upgrades require a new reviewed lock and successful integration tests. Container tags are version-pinned, not immutable image digests.

## Prerequisites

Use a dedicated Linux VM, at least 4 CPUs, 8 GB RAM (16 GB recommended), and enough disk for images, event storage and certificates. Docker Engine, Docker Compose >= 2.24.4, Git, Bash, OpenSSL, sudo, and internet access to GitHub and Docker Hub. Docker access is root-equivalent. Do not run the lab on a shared/production host. See [upstream Wazuh deployment](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html).

Explicitly review and apply the host kernel prerequisite:

```bash
sudo sysctl -w vm.max_map_count=262144
```

If your existing value is higher, leave it unchanged. The installer does not change sysctl itself.

## Run the lab

From the repo root:

```bash
python3 scripts/wazuh_lab.py prepare
python3 scripts/wazuh_lab.py up
python3 scripts/wazuh_lab.py demo
python3 scripts/wazuh_lab.py status
```

Preparation clones the exact upstream Docker and installation-assistant commits, builds its certificate tool, generates new local credentials and certificates, and validates the resolved Compose ports. Only the dashboard is published: **https://127.0.0.1:8443**. Manager, indexer and test agent have no published host ports. The CA and secrets stay in the ignored private workspace; the dashboard certificate is issued for `wazuh.dashboard`, so use a local hosts entry and the generated CA if accessing interactively with hostname validation. Read the generated dashboard admin password privately from `.sgcyber/wazuh-lab/wazuh-docker/single-node/config/credentials/indexer.env`. Never commit or share credentials or CA keys. Back them up securely.

The demo enrolls a test agent using a one-use token, configures a monitored file and writes a unique fabricated failed-login line using a documentation-only IP address. It verifies health and enrollment, checks for an enabled authentication detector, requests an upstream content synchronization if none is observed, and requires a classified failed-authentication event and finding linked to its exact backing index and document ID. Content synchronization may contact the public Wazuh CTI service. It never attempts an actual login or scans other systems. Only synthetic event classification, detector readiness, sanitized IDs and check results are saved to `.sgcyber/wazuh-evidence.json`. Partial evidence remains available if detection times out; the command still fails and does not claim successful detection. See [log collection reference](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuring-log-collection/monitoring-log-files.html).

```bash
python3 scripts/wazuh_lab.py down
```

This stops the lab without deleting volumes. Never regenerate credentials against an initialized deployment. For a new, isolated test, use a fresh `--home` before the subcommand and ensure port 8443 is free.

## Evidence and scope

See [GitHub Actions](https://github.com/leongxudong/sg-open-cybersecurity/actions/workflows/lab-ci.yml) for actual execution results and downloadable synthetic evidence artifacts. A passing lab run proves only the scoped path above, not full SIEM operations, Windows endpoint support, log retention, alert tuning, 24/7 monitoring, or compliance. Deployment must be validated in the actual target environment. No production or employer logs are accepted.
