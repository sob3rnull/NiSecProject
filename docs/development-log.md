# Development log

This is a retrospective reconstruction from Git evidence, prepared 29 November 2026. Dates below are recorded Git author timestamps with their original offsets, not independently verified dates when the work was performed. Commit subjects describe recorded changes, not proof that tests or deployments succeeded.

The table samples the earliest and later changes reachable from the reviewed default-branch commit `0f8b2407c77a650ae5d3186189dbfc175d723c59`. It is not a fabricated day-by-day log or an exhaustive list of commits.

| Recorded timestamp | Commit | Recorded subject | Changed paths (sample) |
|---|---|---|---|
| 2026-08-12T14:51:38+06:30 | [c028bfb1](https://github.com/sob3rnull/NiSecProject/commit/c028bfb15fe91a1d2aab5f5d961b25271e13089b) | Initial commit: NISec detection lab | `.editorconfig`, `.gitattributes`, `.gitignore`, `Makefile` (+46 other paths) |
| 2026-08-12T15:29:21+06:30 | [52844cb1](https://github.com/sob3rnull/NiSecProject/commit/52844cb16f586890a17015e834fe1a5df53eead5) | Apply max-effort code review fixes | `Makefile`, `Vagrantfile`, `attacks/01_nmap_scan.sh`, `attacks/02_ssh_bruteforce.sh` (+19 other paths) |
| 2026-09-15T16:18:00+06:30 | [ddb9acb0](https://github.com/sob3rnull/NiSecProject/commit/ddb9acb08b8835a708e95a1303b64a41f6edfaad) | made it windows compactible | `README.md`, `capture/README.md`, `deploy-docker/README.md`, `docs/runbook.md` (+5 other paths) |
| 2026-09-16T05:44:08+09:00 | [0faa0728](https://github.com/sob3rnull/NiSecProject/commit/0faa0728ea75c9857ffa97aad31e890f1e237356) | Merge feature/analysis-pipeline into master | Merge or metadata change; inspect commit |
| 2026-09-17T00:35:11+09:00 | [8a08d35d](https://github.com/sob3rnull/NiSecProject/commit/8a08d35d88fa87644fcb60bf0a9de0e7290c23ec) | updated docs | `README.md`, `docs/ai-correlation.md`, `docs/ai-html-report.md`, `docs/architecture.md` (+3 other paths) |
| 2026-09-17T02:34:41+06:30 | [dc9f4b3f](https://github.com/sob3rnull/NiSecProject/commit/dc9f4b3fa1f50c1e3a156feb1ffbef5bb7082098) | latest | `README.md`, `Vagrantfile` |
| 2026-11-19T23:47:28+06:30 | [0f8b2407](https://github.com/sob3rnull/NiSecProject/commit/0f8b2407c77a650ae5d3186189dbfc175d723c59) | Publish reviewed portfolio introduction | `README.md` |

## What the record cannot establish

- The date the idea was first conceived, work done before Git, and unrecorded alternatives are unknown.
- A commit called final, fix or test does not establish completion, correctness or a passing check.
- Team contributions are not inferred from commit counts or authorship percentages.
- Other remote branches were inventoried; this log follows the reviewed default branch.

## Current verification

Audit run: 13 report tests and 11 correlation tests passed with external network connections blocked. The PowerShell dry-run and mock commands also completed with zero API calls; mock output used a separate empty evidence directory. This does not cover a live VM run or real Gemini response.

Reporting and correlation unittest suites exist. Live VM scenarios and a real Gemini integration were not rerun in this documentation audit.
