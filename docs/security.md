# Security considerations

This is a source-based review of `0f8b2407c77a`, prepared 29 November 2026; it is not a security certification or exhaustive penetration test.

## Trust boundaries

- Keep test traffic inside the explicitly authorized lab; a host-only adapter alone does not prove every script is confined.
- The renderer owns factual tables and escaping. Model output remains untrusted narrative.
- Public evidence and earlier documentation contain lab topology. New overview documents use node roles rather than private addresses.

## Known implementation limits

- The report fingerprint omits the model and mode; changing models or moving between mock and Gemini modes does not isolate cached narratives.
- Dry-run hardcodes report_incidents to 1; it does not demonstrate complete multiple-incident reporting.
- The test named invalid_json calls Gemini with no API key; this does not exercise an actual malformed provider response.
- Recorded lab results describe specific runs, not general detection coverage.

## Evidence

- [Vagrantfile](../Vagrantfile) — VM definitions and lab provisioning.
- [nisec.ps1](../nisec.ps1) — Existing Windows command entry point.
- [scripts/measure-detection.sh](../scripts/measure-detection.sh) — Scenario measurements.
- [scripts/nisec_report/pipeline.py](../scripts/nisec_report/pipeline.py) — Evidence, cache, narrative and renderer coordination.
- [scripts/nisec_report/html_renderer.py](../scripts/nisec_report/html_renderer.py) — Self-contained HTML rendering.
- [tests/test_report.py](../tests/test_report.py) — Offline reporting checks.

## Verification still required

Reporting and correlation unittest suites exist. Live VM scenarios and a real Gemini integration were not rerun in this documentation audit.

Add model and mode to cache identity, make incident counts data-driven, and test malformed responses and cache isolation. Obtain approval before changing implementation.

Do not put credentials, real personal records or internal topology into public issues or demonstration artifacts. Report suspected sensitive-data exposure privately to the maintainers; no dedicated security contact or response SLA is asserted here.
