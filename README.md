# Koios Sentinel

Koios scans files with ClamAV and monitors file changes on Linux. The local
dashboard shows findings, skipped files and device health.

## Quick start

With Python 3.14+ and up-to-date ClamAV definitions, run from the repository root.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/koios-sentinel scan ~/Downloads
.venv/bin/koios-sentinel dashboard
```

Open the printed link. Bundle installs add a **Koios Sentinel** desktop
shortcut with **Scan now** and **Scan frequency** controls.

Koios starts in observation mode. Reports stay local and normally expire after
30 days. Bundle installs schedule daily scans. [ChatGPT reviews](docs/GUIDE.md#reviews-using-your-chatgpt-subscription)
are opt-in. Reviews send redacted summaries using your ChatGPT sign-in without an API key.

[Guide](docs/GUIDE.md) · [Linux bundle](docs/GUIDE.md#linux-user-bundle) · [Windows preview](docs/GUIDE.md#windows-observation-preview-amd64) · [Progress](docs/PROGRESS.md)
