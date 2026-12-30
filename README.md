# Koios Sentinel

A local, observation-first Linux security assistant. The first runnable milestone scans files with ClamAV, records coverage and findings separately, and stores reports in a private SQLite database. No updates, quarantine, deletion, repairs, or cloud uploads are performed.

## Run from this repository

Python 3.14+ and an installed ClamAV scanner with signatures are required. Koios does not install or refresh antivirus definitions automatically.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/koios-sentinel scan ~/Downloads
.venv/bin/koios-sentinel history
.venv/bin/koios-sentinel report REPORT_ID
.venv/bin/koios-sentinel report REPORT_ID --redacted
.venv/bin/koios-sentinel status
```

`python -m koios_sentinel` also works. `--state-dir DIRECTORY` before the command selects a separate database, useful for tests. By default state is in `$XDG_STATE_HOME/koios-sentinel` or `~/.local/state/koios-sentinel`.

A scan report distinguishes:

- **completed**: every discovered regular file has a recognized scanner result, with no reported coverage failures. This is not a guarantee that a file is safe.
- **incomplete**: unreadable/missing paths, excluded symlinks or special files, archive limits/encryption, missing results, or a partial scanner error prevented complete coverage.
- **failed**: the scanner was unavailable, could not start, or failed without scanning any files.

Findings and urgency are independent of completion status. Signature age over 48 hours, or unknown age, raises a warning. The worker preserves findings produced before a timeout. Files can change during a scan; this is not a filesystem snapshot. Only selected scopes are checked, and ClamAV's format support and detection limits still apply.

Exit codes: `0` completed without findings, `1` completed with findings, `2` incomplete or failed, `3` stopped or another scan is running. `scan --retry` retries a failed run once and stores both attempts.

## Daily observation timer

The supplied user service scans Downloads, `/tmp`, and `/var/tmp`, with low CPU/IO priority. Inspect and customize the scope before enabling it. These commands install the current checkout into a dedicated virtual environment and enable scanning; they do not enable any maintenance actions.

```sh
python3 -m venv ~/.local/share/koios-sentinel/venv
~/.local/share/koios-sentinel/venv/bin/python -m pip install .
mkdir -p ~/.local/state/koios-sentinel ~/.config/systemd/user
chmod 700 ~/.local/state/koios-sentinel
cp systemd/koios-sentinel.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now koios-sentinel.timer
systemctl --user list-timers koios-sentinel.timer
```

The service's default state directory is fixed to match its writable sandbox path. The timer uses `Persistent=true`: when the user systemd manager starts again, one missed activation is caught up, with up to 15 minutes of random delay. This does not replay every missed day. User services normally start at login; boot-time operation without login requires a separately configured user manager. The timer does not prove the seven-day pilot has passed.

```sh
systemctl --user start koios-sentinel.service
journalctl --user -u koios-sentinel.service
systemctl --user disable --now koios-sentinel.timer
```

Raw scan reports are kept out of the journal; inspect the database with `history` and `report`. Expected detection/failure exit codes do not mark the timer unit failed. Review reports to assess coverage; successful unit execution alone does not mean a clean scan.

`stop` persists an emergency stop and blocks subsequent scans/retries. A currently running read-only scan may finish. `resume` allows observation again. No privileged action executor exists in this milestone.

## Privacy and retention

State files are created with private permissions. Raw reports stay local and are pruned after 30 days on the next scan, or with `prune`. A per-report pending review entry is stored for later cloud integration, but nothing is sent. Redacted exports use an explicit field allowlist: IDs, timestamps, status, counts, coverage, and signature age. Personal paths, scanner output, and signature names are excluded. Backups and copies made outside Koios have their own retention.

## Development and acceptance

```sh
.venv/bin/python -m unittest discover -s tests -v
systemd-analyze --user verify systemd/koios-sentinel.service systemd/koios-sentinel.timer
```

Unit validation expects the documented installation path to exist. Tests cover complete, incomplete and failed scans, detection/limit parsing, timeout evidence, redaction, retention, stop persistence and one retry. The fixtures use a fake scanner; the real ClamAV smoke-test results and uncompleted rollout gates are in [docs/PROGRESS.md](docs/PROGRESS.md).

The broader roadmap includes rootkit/file integrity monitoring, a local dashboard, opt-in cloud review, policy-bound approvals and recovery, hardware/diagnostic monitoring, and Windows packaging. See [docs/PROGRESS.md](docs/PROGRESS.md). This repository does not yet implement or claim those capabilities.

## Action previews and audit

`preview action.json` classifies a supported proposed action using the strictest matching rule. `preview action.json --request` stores a five-minute review request. `decide REQUEST_ID FINGERPRINT approve` (or `deny`) records one decision for that exact preview. These commands do **not** execute an action or provide OS authentication. Repeated requests need separate decisions, and changed or expired previews cannot be approved.

An example input:

```json
{
  "operation": "install_update",
  "target": "example-app@2",
  "parameters": {"version": "2"},
  "reason": "Preview available update",
  "requires_elevation": false,
  "update_class": "unclassified",
  "reversible": false
}
```

Security, mixed and unclassified updates require restricted review. Elevation and firewall/protected-setting operations always require the administrative rule. Future adapters must independently establish update classification, elevation and recovery facts; this preview input is not trusted execution evidence. `audit` shows local proposals and decisions. `maintenance on` pauses new nonessential scans while existing reports remain available; `maintenance off` restores normal scheduling. Emergency stop cancels pending/approved requests, and resuming does not revive their approval.

## Local dashboard

```sh
.venv/bin/koios-sentinel dashboard
```

Open the session link printed by the CLI. The server listens only on `127.0.0.1:8765` (`--port` chooses another port). Keep the link private: it contains a random access token. The browser removes the token from the address bar and keeps it in session storage for refreshes. Restarting the server rotates the token. This protects against unauthenticated local HTTP requests and cross-site access; it is not a defense against malware already running as your desktop user.

The dashboard works offline and reads the latest 100 reports, review queue entries and audit events. It has no mutation endpoint. Private paths are shown only in authenticated report details. Assets are bundled with the package; Node is required only when rebuilding the frontend.

```sh
cd frontend
npm ci
npm run build
npm test
```

Browser tests use `/usr/bin/chromium`, or `CHROMIUM_PATH` if set, and a temporary fixture database. They require the Python development environment above. Build output is committed so a Python-only installation can serve the dashboard. After frontend changes, rebuild and commit both the source and generated assets. The build includes bundled dependency license notices.
