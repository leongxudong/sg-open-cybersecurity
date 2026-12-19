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

[GitHub Actions run 50515216385](https://github.com/leongxudong/sg-open-cybersecurity/actions/runs/50515216385) tests commit `9066b5f7643648bfe34e42ccf200a683108ecc42`. The unit tests, signed restic recovery test and Wazuh's central deployment have passed. The end-to-end synthetic Wazuh detection test was still in progress when this record was updated; follow the run for the final result. The workflow publishes the SIEM evidence artifact only when all assertions succeed.

## Control relevance

| Verified scope | Candidate CSA references | What remains unproven |
|---|---|---|
| Synthetic backup and recovery | CE A.8; CT B.10, B.22 | Backup coverage, isolation, schedules, retention, business recovery objectives, independent restore exercises |
| Wazuh service health | CT B.16 | Health alone is not monitoring coverage, a response capability, evidence of sustained operation, or a rule detection test |
| Wazuh event/finding test (not yet passed) | CT B.16; supports CE A.9 / CT B.21 workflow | Analyst response, incident escalation, real source onboarding, tuning, retention, ongoing monitoring |

All catalogue control rows remain **mapped-only**. The purpose of these tests is to build reproducible evidence of particular technical capabilities, not mark controls as compliant. Next technical milestone: isolated vulnerability management with Greenbone and DefectDojo, from authorized test asset scan to tracked finding and verified remediation.
