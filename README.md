# Koios Sentinel

Koios Sentinel is a Linux desktop security assistant. It scans files with
ClamAV, monitors selected files for changes and shows findings, coverage
gaps and device health in a local dashboard.

## Quick start

From the repository root, use Python 3.14+ and ClamAV with current definitions.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/koios-sentinel scan ~/Downloads
.venv/bin/koios-sentinel dashboard
```

Open the private session link printed by the dashboard. Check **Report history**
for findings and skipped files. An incomplete scan can still contain findings.

## Privacy and control

Koios starts in observation mode. Scheduled scans and cloud review are opt-in.
Raw reports stay local and normally expire after 30 days. Optional Codex
reviews use your ChatGPT sign-in and send redacted summaries. No API key is required.

## Documentation

- [Daily scans and pilot](docs/GUIDE.md#daily-observation-timer) · [File monitoring](docs/GUIDE.md#file-integrity-monitoring)
- [ChatGPT reviews](docs/GUIDE.md#reviews-using-your-chatgpt-subscription) · [Privacy](docs/GUIDE.md#privacy-and-retention)
- [Linux bundle](docs/GUIDE.md#linux-user-bundle) · [Windows preview](docs/GUIDE.md#windows-observation-preview-amd64)
- [Operating guide](docs/GUIDE.md) · [Development progress](docs/PROGRESS.md)
