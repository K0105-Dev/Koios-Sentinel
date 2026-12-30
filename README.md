# Koios Sentinel

Koios Sentinel is a personal Linux system administration assistant I'm building in Python. My goal is to make routine maintenance easier while keeping security updates under my control.

> **Status: Early development.** I'm setting up the repository and Python environment on Kali Linux. There’s no runnable application yet.

## Overview

I want Koios to answer three questions after every scheduled check:

- What did it actually check?
- What changed since the last run?
- What needs my attention or approval?

For example, a scan that finds no threats but skips a directory should tell me which directory it missed and why. I want to know how much of the system the scan covered before I trust the result.

## Planned features

- **Security scans** — Schedule ClamAV scans with systemd and record results, skipped files, and signature age in SQLite.
- **System health checks** — Track failed services, disk space, and hardware health. Flag changes that warrant investigation.
- **Software maintenance** — Check for updates regularly, automate approved routine maintenance, and ask before installing security updates.
- **AI-assisted reports** — Summarize findings in plain language and suggest next steps. Keep the original results available for review.
- **Recovery and oversight** — Log proposed actions, approvals, and outcomes. Provide a way to pause automation and document recovery steps for changes.

## First milestone · v0.1

The first version will focus on a single daily scan. During a seven-day observation period, Koios will collect and report findings without changing the system in response.

- [ ] Run a Python worker on a systemd timer.
- [ ] Record what ClamAV scanned, what it skipped, and how old its signatures were.
- [ ] Store each run in SQLite and generate seven daily reports.
- [ ] Verify that a missed scan runs when the machine comes back online.

## Development status

The local Git repository and Python virtual environment are set up. The next steps are to define project metadata in `pyproject.toml`, create the source and test directories, and build the first scan worker.

I'm building Koios Sentinel by hand to learn Python, Linux administration, and defensive security. I'll update this README as each feature becomes usable.
