# Validation evidence

This page distinguishes live integration tests from tooling candidates. Passing a scope-limited synthetic test does not prove production deployment, compliance, operating effectiveness over time, or certification.

## Current reproducible test suite

[GitHub Actions run 50513757762](https://github.com/leongxudong/sg-open-cybersecurity/actions/runs/50513757762) tested commit `dc74ac92a3266b59badb0b958a750919b6d52d0a` on GitHub-hosted Ubuntu. Tests run with synthetic data only. The run's artifacts contain sanitized JSON, not real operational telemetry or credentials.

| Test | Observed result | Scope |
|---|---|---|
| Catalogue integrity and 28 unit tests | PASS | Structure, Git fixture operations, release handling, checksum/error paths, configuration checks and synthetic fixtures |
| Live source acquisition | PASS | restic v0.20.0 archive resolved to commit `9c88ff768f10c192dc6a87619a65a16374080e33` and matched its local manifest |
| Real backup and restore | PASS | restic 0.20.0 publisher signature and compressed binary checksum verified; isolated repository initialized, snapshot created, repository checked, two synthetic files restored byte-for-byte |
| Wazuh 5.0.0 preparation and service health | PASS | Pinned upstream source, generated credentials and certificates, single-node manager/indexer/dashboard healthy |
| Wazuh agent-to-finding path | FAILED (first attempt) | Test agent enrolled and active; an overly strict collector-log readiness assertion timed out before event injection. Readiness check corrected; rerun required. |

## Control relevance

| Verified scope | Candidate CSA references | What remains unproven |
|---|---|---|
| Synthetic backup and recovery | CE A.8; CT B.10, B.22 | Backup coverage, isolation, schedules, retention, business recovery objectives, independent restore exercises |
| Wazuh service health | CT B.16 | Health alone is not monitoring coverage, a response capability, evidence of sustained operation, or a rule detection test |
| Wazuh event/finding test (not yet passed) | CT B.16; supports CE A.9 / CT B.21 workflow | Analyst response, incident escalation, real source onboarding, tuning, retention, ongoing monitoring |

All catalogue control rows remain **mapped-only**. The purpose of these tests is to build reproducible evidence of particular technical capabilities, not mark controls as compliant. Next technical milestone: isolated vulnerability management with Greenbone and DefectDojo, from authorized test asset scan to tracked finding and verified remediation.
