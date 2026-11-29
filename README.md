# NiSec — Host and network monitoring lab

A reproducible host and network monitoring lab that sends Suricata and Linux telemetry to Wazuh, exercises controlled scenarios, and produces evidence-based reports.

**Status:** Completed academic project. Source reviewed on 29 November 2026 at `0f8b2407c77a`. This status does not imply production readiness.

[Architecture](docs/architecture.md) · [Development log](docs/development-log.md) · [Design decisions](docs/design-decisions.md) · [Security](docs/security.md) · [Earlier project reference](docs/project-reference.md)

## What is implemented

| Location | Responsibility |
|---|---|
| [Vagrantfile](Vagrantfile) | VM definitions and lab provisioning |
| [nisec.ps1](nisec.ps1) | Existing Windows command entry point |
| [scripts/measure-detection.sh](scripts/measure-detection.sh) | Scenario measurements |
| [scripts/nisec_report/pipeline.py](scripts/nisec_report/pipeline.py) | Evidence, cache, narrative and renderer coordination |
| [scripts/nisec_report/html_renderer.py](scripts/nisec_report/html_renderer.py) | Self-contained HTML rendering |
| [tests/test_report.py](tests/test_report.py) | Offline reporting checks |

**Stack:** PowerShell, Bash, Python, Vagrant, VirtualBox, Wazuh, Suricata; optional google-genai.

## Setup and run

Commands below start in the repository root unless an explicit directory change is shown.

Python is sufficient for offline reporting. Optional Gemini uses scripts/requirements-correlate.txt and GEMINI_API_KEY. AI_REPORT_MODE defaults to mock; GEMINI_MODEL defaults to gemini-2.5-flash-lite, with one request and a 30-second timeout. VirtualBox, Vagrant and Git Bash are needed only for the lab. Use the existing up-budget target for a smaller VM footprint.

```powershell
python -m unittest discover -s tests -p test_report.py
.\nisec.ps1 report --dry-run
.\nisec.ps1 report --mock
```

## Verification

Reporting and correlation unittest suites exist. Live VM scenarios and a real Gemini integration were not rerun in this documentation audit.

Audit run: 13 report tests and 11 correlation tests passed with external network connections blocked. The PowerShell dry-run and mock commands also completed with zero API calls; mock output used a separate empty evidence directory. This does not cover a live VM run or real Gemini response.

## Known limitations

- The report fingerprint omits the model and mode; changing models or moving between mock and Gemini modes does not isolate cached narratives.
- Dry-run hardcodes report_incidents to 1; it does not demonstrate complete multiple-incident reporting.
- The test named invalid_json calls Gemini with no API key; this does not exercise an actual malformed provider response.
- Recorded lab results describe specific runs, not general detection coverage.

## Proposed next step

Add model and mode to cache identity, make incident counts data-driven, and test malformed responses and cache isolation. Obtain approval before changing implementation.

## License

No project license file is present at the repository root in this snapshot. No new license has been selected; retain all existing third-party notices.

## Existing demonstration material

- [Example generated report](example-ai-report.html) — retained artifact; not a fresh audit result.
