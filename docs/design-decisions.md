# Design decisions

## Evidence and interpretation

Observed design: a single PowerShell wrapper coordinates Bash and Python. Keeping deterministic evidence processing outside Gemini limits the scope of model-generated claims. This trade-off is visible in pipeline.py, not evidence of a documented comparison with every alternative.

## Source anchors

- [Vagrantfile](../Vagrantfile) — VM definitions and lab provisioning.
- [nisec.ps1](../nisec.ps1) — Existing Windows command entry point.
- [scripts/measure-detection.sh](../scripts/measure-detection.sh) — Scenario measurements.
- [scripts/nisec_report/pipeline.py](../scripts/nisec_report/pipeline.py) — Evidence, cache, narrative and renderer coordination.
- [scripts/nisec_report/html_renderer.py](../scripts/nisec_report/html_renderer.py) — Self-contained HTML rendering.
- [tests/test_report.py](../tests/test_report.py) — Offline reporting checks.

## Trade-offs visible in the implementation

- The report fingerprint omits the model and mode; changing models or moving between mock and Gemini modes does not isolate cached narratives.
- Dry-run hardcodes report_incidents to 1; it does not demonstrate complete multiple-incident reporting.
- The test named invalid_json calls Gemini with no API key; this does not exercise an actual malformed provider response.
- Recorded lab results describe specific runs, not general detection coverage.

## Proposed improvement

Add model and mode to cache identity, make incident counts data-driven, and test malformed responses and cache isolation. Obtain approval before changing implementation.

This proposal is retrospective reviewer analysis, not an accepted roadmap or an implemented feature. No record proving a comparison with unspecified alternative technologies was found in the reviewed material. Existing project guides remain the source for any explicitly documented original rationale.
