# Source downloads and modular deployment

The project has two distinct stages: acquire source releases, then install and operate reviewed modules. **Source downloads are not installed tools.** The installer includes a versioned, publisher-signature-verified restic binary installation and a dedicated executable [Wazuh SIEM lab](../modules/wazuh/README.md). Other core service installations and cross-tool integration are future work. See the [CI record](https://github.com/leongxudong/sg-open-cybersecurity/actions/workflows/lab-ci.yml) for actual live test results.

## Prerequisites

- Python 3.10+, Git, network access to the official upstream hosts and adequate local disk space. Linux/macOS or Windows with Python and Git for source acquisition; Linux/macOS amd64 or arm64 for the current restic installer.
- A private, user-controlled working directory. Do not run as administrator/root. No Docker, GitHub account or paid services are required just to download public source archives.
- GitHub restricts unauthenticated requests. If necessary, supply an environment variable named `GITHUB_TOKEN` with a read-only token for release metadata. Never commit or paste tokens into issues or commands. The script performs no GitHub writes.
- For applications, prepare a dedicated lab. Some, such as firewalls, directory servers, MDM and network sensors, must use dedicated VMs, devices or specific network placement. Do not deploy them all on your workstation.

## Quick start

```bash
git clone https://github.com/leongxudong/sg-open-cybersecurity.git
cd sg-open-cybersecurity
python3 scripts/sgcyber.py list
python3 scripts/sgcyber.py download --all
```

On Windows use `py -3` instead of `python3` if appropriate. The downloader attempts all 49 catalogue source repositories, one at a time, and reports skipped/failed entries, with a nonzero exit status on partial failure. It never executes downloaded files, installs dependencies, unpacks the archives or starts services. Each successful result is retained even if another entry fails. Downloading all projects may take substantial time and disk space; use the core or individual modes when practical.

| Command (after `python3 scripts/sgcyber.py`) | Result |
|---|---|
| `download --all` | Attempt to acquire all 49 primary source trees |
| `download --core` | Download the 17 core candidate source trees |
| `download --tool wazuh --tool greenbone` | Only selected tools |
| `update --all` | Check release changes; no downloads or service changes |
| `update --core --download` | Acquire resolved core versions and retain old archives |
| `verify` | Rehash retained archives against the local manifest |
| `rollback wazuh COMMIT_SHA` | Select a previously archived version; does not roll back running services |
| `prepare wazuh` | Acquire official Wazuh Docker release source (not a deployment) |
| `python3 scripts/wazuh_lab.py prepare/up/demo` (separate commands) | Prepare pinned Wazuh 5.0.0, deploy to isolated Linux host, and run synthetic event/finding test |
| `install core --plan` | Show the core module plan; no deployment |
| `install restic` | Stage a publisher-signature/checksum-verified restic binary locally, subject to prerequisites |

Use `--home /path/to/private/workspace` before the subcommand to change the output directory. Default: `.sgcyber/`, ignored by Git. Only one writing operation can run at a time. If interrupted, confirm the process has exited before removing a stale `.writer.lock`; inspect any unrecorded archive rather than trusting it. The tool deliberately refuses to overwrite an archive without a recorded integrity entry. Do not upload the workspace or real evidence to GitHub.

## Release selection and reproducibility

For GitHub projects, use the [GitHub latest release endpoint](https://docs.github.com/en/rest/releases/releases#get-the-latest-release), reject drafts/prereleases, then resolve the release tag to an exact Git commit. If no published release exists (HTTP 404), or a project uses a non-GitHub upstream, use the highest unambiguous numeric version tag, labeled **numeric-tag-candidate**. A numeric tag is a heuristic, not evidence that a vendor supports it or considers it stable. Review those selections before use. If no recognizable stable tag exists, or release metadata, network, tag resolution or integrity checks fail, skip the tool and report the error rather than downloading an arbitrary development branch. A published release may also use project-specific naming; read release notes before approving it.

The tool clones each chosen tag into a temporary bare repository, checks for a moved tag, and creates a source-only tar.gz at the exact commit. `manifest.json` records upstream, tag, selection method, commit, time, local SHA-256 and retained history. Git submodules, Git LFS objects, proprietary/paid add-ons, dependencies, compiled packages, container images and external feeds are not fetched automatically. The WireGuard archive covers **wireguard-tools**, not every OS implementation; Proxmox Backup Server covers its main source repository only.

SHA-256 against the local manifest detects accidental or later corruption, not malicious upstream content or authenticity. Review the tag/release signature where available, release advisories, licence and edition, SBOM/dependencies and configuration before running software. Source bundles may contain separately licensed components. Never use a numeric-tag candidate as a production baseline without review.

## First installable module: restic

This installs only a versioned user-local binary, never creates a backup repository, writes credentials, runs the binary or modifies PATH. Supported hosts: Linux/macOS amd64 and arm64.

1. Install GnuPG from a trusted platform package manager.
2. Obtain the restic signing key through a trusted channel and independently verify its full fingerprint against the [official restic installation instructions](https://restic.readthedocs.io/en/stable/020_installation.html). The currently pinned full fingerprint is `CF8F18F2844575973F79D4E191A6868BD3F7A907`. Import the verified key into your local GnuPG keyring. If upstream rotates keys, the installer must be reviewed and updated; it fails closed on a mismatch.
3. Run `python3 scripts/sgcyber.py install restic`. It downloads the release SHA256SUMS and detached signature, authenticates the signed checksum list with the pinned primary key (or its signing subkey), checks the selected official compressed binary, then stages only that binary, receipt and signed checksum files. No sudo or global installation.
4. Review the receipt, then explicitly run the resulting binary path printed by the command (e.g. with `version`). See upstream instructions for creating a test repository and an isolated restore test. Use an appropriate source directory, isolated backup destination and secure password storage. Keep previous staged binaries until compatibility and restore tests pass.

Updating restic is explicit: rerun the installer to stage a newly published version. An already staged version is not overwritten. Choose a previously verified binary by its full path for binary rollback, provided its repository format remains compatible; restore service/data separately as required.

## Wazuh source acquisition and SIEM deployment

Run `python3 scripts/sgcyber.py prepare wazuh`. This acquires the official [wazuh-docker](https://github.com/wazuh/wazuh-docker) repository as a versioned archive distinct from Wazuh source. Review the selected stable release, verify upstream provenance, then follow [Wazuh Docker deployment](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html) for that version.

Use a dedicated Linux lab host meeting the upstream hardware and kernel prerequisites; Docker is not required to acquire the archive. Before any deployment, review published ports, restrict management services to trusted administration networks or localhost, rotate default credentials, configure certificates, validate configuration and allocate persistent volumes with backup. Do not start upstream defaults on a public network. The source acquisition command does not extract or execute the stack. Use the separate [Wazuh lab module](../modules/wazuh/README.md) to prepare and run the pinned 5.0.0 stack with loopback-only dashboard and synthetic agent. Run the [monitoring workflow](../playbooks/security-monitoring.md) for operational design.

## Status and deferred functionality

| Capability | Implementation status |
|---|---|
| Source downloads | Local Git fixture tests; live restic source acquisition verified by CI, other upstreams still require testing |
| Version checking, history, source rollback, integrity recheck | Implemented and unit-tested offline |
| restic recovery | Real publisher-key and signed release check, binary execution, repository check and byte-identical synthetic restore verified by CI |
| Wazuh lab | Dedicated pinned deployment and synthetic event/finding assertions; consult the CI run for the observed result |
| Full core install and upgrade | Planned; `install core --plan` is informational, not an installer |

Run `python3 -m unittest discover -s tests -v` for offline validation. No downloaded third-party code is executed by the tests. See [architecture](architecture.md) and the [gap register](gap-register.md) for next work.

For the actual observed test records, see [validation evidence](validation.md).
