# Security policy

This independent project is a **lab/reference implementation**, not a managed cybersecurity service or a production hardening guarantee. Run modules only against your own explicitly authorized systems in an isolated test environment.

- Downloaded source archives are not executed by the downloader. Review upstream licences, published security advisories, release signatures/digests, dependencies and supported versions before deploying them.
- Use the pinned release and stated resource prerequisites for each module; avoid public management ports, default credentials, unaudited automation and collecting real user data in a public CI run.
- Keep runtime directories, credentials, CA keys and real evidence outside Git. Rotate exposed credentials and remove affected history through appropriate repository procedures. Never include private data in issues or test artifacts.

For vulnerabilities in this project's own code, use GitHub's private vulnerability reporting if available. Otherwise open a minimal issue requesting a private contact method, without exploit details, tokens or sensitive evidence. For third-party vulnerabilities, follow the appropriate upstream project's disclosure process.

Only the capabilities and versions documented in [validation evidence](docs/validation.md) have observed test results. A passed test is scoped to its environment and commit; it does not validate every deployment or CSA control.
