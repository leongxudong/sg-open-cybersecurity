# Validation evidence

This page distinguishes live integration tests from tooling candidates. Passing a scope-limited synthetic test does not prove production deployment, compliance, operating effectiveness over time, or certification.

## Current reproducible test suite

[GitHub Actions run 50513757762](https://github.com/leongxudong/sg-open-cybersecurity/actions/runs/50513757762) tested commit `dc74ac92a3266b59badb0b958a750919b6d52d0a` on GitHub-hosted Ubuntu. Tests run with synthetic data only. The run's artifacts contain sanitized JSON, not real operational telemetry or credentials. GitHub artifact retention is 30 days; this page preserves the observed outcomes and source run links.

| Test | Observed result | Scope |
|---|---|---|
| Catalogue integrity and 28 unit tests | PASS | Structure, Git fixture operations, release handling, checksum/error paths, configuration checks and synthetic fixtures |
| Live source acquisition | PASS | restic v0.20.0 archive resolved to commit `9c88ff768f10c192dc6a87619a65a16374080e33` and matched its local manifest |
| Real backup and restore | PASS | restic 0.20.0 publisher signature and compressed binary checksum verified; isolated repository initialized, snapshot created, repository checked, two synthetic files restored byte-for-byte |
| Wazuh 5.0.0 preparation and service health | PASS | Pinned upstream source, generated credentials and certificates, single-node manager/indexer/dashboard healthy |
| Wazuh agent-to-finding path | FAILED (first attempt) | Test agent enrolled and active; an overly strict collector-log readiness assertion timed out before event injection. Readiness check corrected; rerun required. |

## Second run

[GitHub Actions run 50514321885](https://github.com/leongxudong/sg-open-cybersecurity/actions/runs/50514321885) tested commit `728ed2a3d11a54a81a71703da288a5b69d5cbe9e`. Unit checks and signed restic backup/restore passed a second time; Wazuh stack health, agent enrollment and log collector daemon readiness passed. The unique synthetic event was not found within the search timeout. No detection claim is made. The next revision checks authenticated indexer connectivity, verifies the injected line inside the agent, broadens search across normalized event streams and adds bounded retries and sanitized failure diagnostics.

## Third run

[GitHub Actions run 50515216385](https://github.com/leongxudong/sg-open-cybersecurity/actions/runs/50515216385) tests commit `9066b5f7643648bfe34e42ccf200a683108ecc42`. The unit tests, signed restic recovery test and Wazuh's central deployment have passed. Authenticated indexer connectivity, agent enrollment, collector readiness, synthetic line visibility and unique event indexing all passed. The subsequent finding search timed out; the end-to-end detection gate failed. The indexed document's classification was not recorded, so this is evidence of ingestion only, not proof of detection.

The next revision checks for an enabled authentication detector before event injection, requests the documented content synchronization when readiness is not established, checks the structured authentication fields, and requires the finding to refer to the exact source index and document ID with a rule ID. It publishes sanitized partial evidence even on failure. See [Wazuh detector synchronization troubleshooting](https://documentation.wazuh.com/current/wazuh-cti/troubleshooting.html) and [finding fields](https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/wcs-field-reference/findings-fields.html).

## Fourth run — end-to-end SIEM passed

[GitHub Actions run 50516869378](https://github.com/leongxudong/sg-open-cybersecurity/actions/runs/50516869378) tested commit `93848caf39f46a836163731773b63765fbd08faf` on GitHub-hosted Ubuntu on 20 December 2026 (Singapore time). All three jobs succeeded.

| Verification | Observed result |
|---|---|
| Catalogue validation and 30 unit tests | PASS |
| restic publisher-signed installation, backup and byte-identical restore | PASS |
| Wazuh manager, indexer, dashboard health and authenticated TLS | PASS |
| Isolated agent enrollment and running log collector | PASS |
| Standard `normalized-authentication` detector enabled | PASS |
| Synthetic authentication failure parsed as `system-auth`, outcome `failure`, matching username and documentation-only source IP | PASS |
| Actual Wazuh finding linked by `event.index` and `event.doc_id` to a synthetic source event, with a rule ID | PASS |
| Sanitized evidence artifacts | PASS — both `wazuh-siem-evidence` and `restic-recovery-evidence` uploaded (30-day retention) |

The authentication detector was already enabled in this run, so the conditional content synchronization fallback was not exercised live. The run establishes one scoped, reproducible synthetic authentication detection; it does not establish broader detection coverage or production operating effectiveness.

## Vulnerability management — DefectDojo fixture passed; live scan deferred

[DefectDojo fixture run 50566292648](https://github.com/leongxudong/sg-open-cybersecurity/actions/runs/50566292648) tested commit `2cb95e7eef8f3a22c48a70f65bd0a6ca510d43a9` on 20 December 2026 (Singapore time).

| Verification | Observed result |
|---|---|
| 40 automated unit tests | PASS |
| Pinned DefectDojo 3.6.100 deployment and authenticated REST API | PASS |
| OpenVAS Parser v2 import into a new test and exact active finding | PASS |
| Reimport of identical report preserved one finding with the same ID | PASS |
| Clean synthetic reimport closed that exact finding as mitigated | PASS |
| Sanitized fixture evidence artifact | PASS — `defectdojo-fixture-evidence` (30-day retention) |
| Actual Greenbone scan and comparable remediation rescan | FAILED — [live run 50566292656](https://github.com/leongxudong/sg-open-cybersecurity/actions/runs/50566292656) |

The parser fixture uses project-generated XML, not a live scan. The separate Greenbone workflow requires the actual scanner to detect anonymous FTP access in the isolated target, import the baseline, deny anonymous access, retest the same target/port and close the corresponding finding. A failed or incomplete scan must not close findings. Run 50566292656 successfully started the Greenbone manager and authenticated GMP and DefectDojo, but the disposable FTP target was not running at the scan gate. The target uses Python 3.13 with pyftpdlib installed without its Python 3.12+ compatibility dependencies; this is a likely cause, not confirmed by target logs. Live scanner validation is deferred, and the workflow is manual-only until revisited. No vulnerability-scanning success or control compliance is claimed.

## Control relevance

| Verified scope | Candidate CSA references | What remains unproven |
|---|---|---|
| Synthetic backup and recovery | CE A.8; CT B.10, B.22 | Backup coverage, isolation, schedules, retention, business recovery objectives, independent restore exercises |
| Wazuh service health | CT B.16 | Health alone is not monitoring coverage, a response capability, evidence of sustained operation, or a rule detection test |
| Wazuh classified authentication event and ID-correlated finding (passed) | CT B.16; supports CE A.9 / CT B.21 workflow | Analyst response, incident escalation, real source onboarding, tuning, retention, ongoing monitoring |

All catalogue control rows remain **mapped-only**. The purpose of these tests is to build reproducible evidence of particular technical capabilities, not mark controls as compliant. Vulnerability management is under validation: DefectDojo's fixture lifecycle passed; the Greenbone live scan gate failed and is deferred.
