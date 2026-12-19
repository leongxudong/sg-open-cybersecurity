# Security monitoring — planned lab workflow

Mapping: CE A.6, A.9; CT B.12, B.16, B.21. Candidates: Wazuh and DFIR-IRIS. Status: workflow design only, not executed.

1. Deploy a supported, pinned Wazuh release in a private isolated lab. Secure credentials, TLS and administrator roles. Enrol an authorized test endpoint using the official agent instructions.
2. Record expected sources, agent status, host identifier and time synchronization. Validate that ordinary test log events arrive and are searchable; record the timestamp and source.
3. Use a benign test event, such as a controlled unsuccessful login to a dedicated lab account, against a documented detection rule. Confirm the alert, source and time; avoid account lockout and do not simulate on production.
4. Create an incident case in DFIR-IRIS (manual initially). Link the event, classification, owner and escalation path. Verify restricted access to the case. Follow approved containment procedures; keep automated disruptive actions disabled until explicitly tested and authorized.
5. Document triage, disposition and closure, including missed events and false positives. Test loss of agent connectivity and recovery; configure escalation for coverage gaps.
6. Establish monitored hours, retention, backup/restore, alert tuning and named response contacts; do not claim 24/7 coverage without staff.

Acceptance: healthy test agent; searchable event; documented alert and handoff; case closure record; missing-source test; coverage limits recorded. Keep event data private and redact any public examples.

Upstream: [Wazuh documentation](https://documentation.wazuh.com/), [DFIR-IRIS](https://github.com/dfir-iris/iris-web).
