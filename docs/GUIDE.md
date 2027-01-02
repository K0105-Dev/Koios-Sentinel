# Koios Sentinel operating guide

[Back to the quick start](../README.md)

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
cp systemd/koios-sentinel.{service,timer} systemd/koios-sentinel-manual.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now koios-sentinel.timer
systemctl --user list-timers koios-sentinel.timer
```

Open **Daily pilot** in the Linux dashboard or run `koios-sentinel pilot`
to review the last seven local dates. New pilot entries require the scan
service cgroup, matching timer name and systemd timer trigger timestamp.
Manual starts, including **Scan now**, still appear in report history.
If the manager omits trigger evidence, that run does not count toward the
pilot. Earlier daily service records retain their original eligibility and
are labeled when the trigger was not recorded.

The final attempt must check at least
one file without failing or deferring. Incomplete scans can count, so inspect
coverage gaps separately. Retries stay with the starting day. Service CPU and
peak memory are cumulative for the invocation. Missing dates can predate
installation. The count never switches on automatic changes.

Each attempt groups gaps by cause. A skipped directory or special file can
add a gap without adding a discovered file. Open the scan for individual
paths and scanner messages.

For the default Linux state directory, the pilot also reads the current
user service and timer from systemd. While a daily scan runs, it shows the
start time, cumulative CPU time and current memory when available. The
dashboard refreshes about every 30 seconds. Systemd may only schedule the
next activation after the current run ends. Running status alone never
counts toward the seven days. Alternate state directories omit host
service readings.

The service's default state directory is fixed to match its writable sandbox path. The timer uses `Persistent=true`: when the user systemd manager starts again, one missed activation is caught up, with up to 15 minutes of random delay. This does not replay every missed day. User services normally start at login; boot-time operation without login requires a separately configured user manager. The timer does not prove the seven-day pilot has passed.

```sh
systemctl --user start koios-sentinel-manual.service
journalctl --user -u koios-sentinel.service
systemctl --user disable --now koios-sentinel.timer
```

Raw scan reports are kept out of the journal; inspect the database with `history` and `report`. Expected detection/failure exit codes do not mark the timer unit failed. Review reports to assess coverage; successful unit execution alone does not mean a clean scan.

`stop` persists an emergency stop and blocks subsequent scans/retries. Linux scans check for pauses during file enumeration, the ClamAV version
check and scanning. A quick `resume` allows future work while preserving the
stop request for the existing run. A scan that finishes before its next
check may still complete. No privileged action executor exists in this milestone.

## Privacy and retention

State files are created with private permissions. Raw reports stay local and are pruned after 30 days on the next scan, or with `prune`. A per-report pending review entry is stored. Nothing is sent unless cloud review is explicitly enabled and a review worker runs. Redacted exports use an explicit field allowlist: IDs, timestamps, status, counts, coverage, and signature age. Personal paths, scanner output, and signature names are excluded. Backups and copies made outside Koios have their own retention.

## Development and acceptance

```sh
.venv/bin/python -m unittest discover -s tests -v
systemd-analyze --user verify systemd/koios-sentinel.service systemd/koios-sentinel.timer
```

Unit validation expects the documented installation path to exist. Tests cover complete, incomplete and failed scans, detection/limit parsing, timeout evidence, redaction, retention, stop persistence and one retry. The fixtures use a fake scanner; the real ClamAV smoke-test results and uncompleted rollout gates are in [project progress](PROGRESS.md).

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

The offline dashboard shows the latest 100 reports and audit events. The review
queue covers all retained entries. You can manage alerts, run local diagnostic
checks and preview APT changes. The dashboard cannot approve or execute
maintenance actions. Node is required only to rebuild the bundled frontend.

```sh
cd frontend
npm ci
npm run build
npm test
```

Browser tests use `/usr/bin/chromium`, or `CHROMIUM_PATH` if set, and a temporary fixture database. They require the Python development environment above. Build output is committed so a Python-only installation can serve the dashboard. After frontend changes, rebuild and commit both the source and generated assets. The build includes bundled dependency license notices.


## Reviews using your ChatGPT subscription

Sentinel can use the official Codex CLI signed in with ChatGPT, without an API key. `codex login status` should report **Logged in using ChatGPT**. Reviews use your account's Codex allowance, not unlimited free API access. See the official [authentication guide](https://learn.chatgpt.com/docs/auth) and [non-interactive usage guide](https://learn.chatgpt.com/docs/non-interactive-mode).

The local adapter was checked against Codex CLI 0.180.0. It starts a separate ephemeral review in a temporary directory, ignores user configuration, excludes project instruction files, disables shell/image/browser/app/plugin/agent tools, and requests a structured response. API-key environment variables are not inherited, and ChatGPT sign-in is required. Codex manages its own credentials; Sentinel never reads or copies the auth cache. Linux reviews require Bubblewrap, user namespaces, a native Codex binary and
a regular file login at `$CODEX_HOME/auth.json` (default `~/.codex/auth.json`).
The reviewer gets a temporary home, a read-only login mount, system runtime
and certificate files, resolver configuration and a disposable workspace.
Online reviews share host networking. There is no unsandboxed fallback.
If the CLI needs to renew credentials, sign in outside the sandbox and
retry after cooldown. Keyring-only logins are unsupported.

Run `.venv/bin/python tests/review_isolation_acceptance.py` to test isolation
using a synthetic login. The separate `tests/live_review_acceptance.py`
test uses the signed-in CLI offline, advances the temporary queue clock
past cooldown and sends one synthetic monthly report online using Codex
allowance. It never enables the host queue.

Inspect exactly what would leave the device, then opt in:

```sh
koios-sentinel review export REPORT_ID
koios-sentinel review enable
koios-sentinel review run --limit 1
koios-sentinel review queue
koios-sentinel review disable
```

Exported fields are report ID, timestamps, event type, status/severity, coverage counts, skipped/finding/error counts, and signature age/staleness. Raw filenames, signatures, scanner messages, files and credentials are excluded. The schema and instructions are included in manual exports. Enabling does not immediately upload anything; `review run` or the optional timer processes due reports. Disabling reviews, entering maintenance mode or pressing emergency stop returns any active report to the queue and blocks new claims. The local worker checks every half second and stops the Codex process when it sees cancellation. Late responses are discarded. Data already transmitted cannot be recalled.

The dashboard review queue shows 25 entries per page. Filter by status to
find older failures or completed reviews. The outstanding count includes
all retained pending, reviewing and failed entries. The CLI lists all retained
reviews by default. Use `koios-sentinel review queue --state failed --page 1`
for one page and counts. New reports or state changes can shift page boundaries.

Reviews persist as pending, reviewing, failed or reviewed. Only one worker owns an active claim, and expired claims can be recovered after interruption. Stale workers cannot overwrite newer results. Failures back off; login and usage-limit failures wait at least an hour, including across worker restarts. A provider failure also holds the remaining queue, preventing repeated calls for every pending report during an outage. There is no guarantee that the provider will avoid duplicate billing if a process dies after receiving a response but before saving it.

The dashboard displays risk, evidence, uncertainty and a suggested next step. Results must match the report ID and a strict schema. Supported suggestions are inspecting the local report, rescanning, reviewing a signature update, reviewing from a trusted environment, or taking no action. No suggestion executes or grants approval. The local finding severity remains visible independently of the AI opinion.

For manual review using ordinary ChatGPT, paste the output of `review export REPORT_ID` into a chat, save its JSON response, then run:

```sh
koios-sentinel review import REPORT_ID response.json
```

This works with automatic cloud review disabled. Imports are validated against the same schema.

After installing Sentinel at the documented service path, the optional hourly timer can retry due reports:

```sh
cp systemd/koios-sentinel-review.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now koios-sentinel-review.timer
```

The timer alone cannot opt you into uploads. Remove it with `systemctl --user disable --now koios-sentinel-review.timer`. It is not automatically installed by the package.

## File-integrity monitoring

Capture selected local configuration files or directories, inspect the preview, and explicitly accept its exact fingerprint:

```sh
koios-sentinel integrity capture /path/to/test-configuration
koios-sentinel integrity show BASELINE_ID
koios-sentinel integrity accept BASELINE_ID FINGERPRINT
koios-sentinel integrity check BASELINE_ID
koios-sentinel integrity list
```

Acceptance expires after 15 minutes and rechecks the selected files. A changed, empty or incomplete preview cannot become an accepted baseline. Files are never restored or changed by this module. Do not baseline a suspected compromised system as trusted; establish a baseline from independently verified state.

Checks compare SHA-256 content digests, file size, permissions, ownership and modification time. New, modified and deleted files are reported. An unreadable directory is a coverage gap, not proof that all its files were deleted. A missing directly selected file is reported as both missing evidence and a finding. Symbolic links, special files and files larger than 16 MiB are excluded with an explanation; `capture --max-bytes` changes the per-file bound. Reads detect common changes during hashing, but this is not an atomic filesystem snapshot or a defense against a compromised kernel. Local baseline records have a consistency fingerprint, not tamper-proof storage against an attacker with the same account.

Reports use the shared observation envelope and appear in the dashboard/review queue. Redacted integrity exports contain coverage and change counts, not paths, digests or ownership details. Accepted baselines are persistent owner configuration; unaccepted proposals and raw reports are pruned after 30 days when retention runs.

For repeated checks:

```sh
koios-sentinel integrity watch BASELINE_ID --interval 60
```

New integrity findings and file coverage gaps queue a desktop alert with
counts. Filenames and digests stay in the local report. Repeating the same
check, including after dismissal, does not notify again until the observed
state changes. Review the evidence before drawing conclusions about a change.

The watcher records a report on the first observation and whenever findings or coverage change. Identical repeated observations are suppressed. Manual `check` always records a report. Emergency stop pauses watcher reads until resumed. Integrity monitoring remains active during maintenance mode. Linux inotify events wake the watcher early. It waits 250 ms to combine bursts,
then compares a fresh snapshot with the accepted baseline. The interval sets
the periodic fallback when notifications are unavailable or missed. Reports
record the trigger and notification coverage. A change reverted before the
snapshot can still be missed. A removed scope may need the periodic check
to resume notifications. Choose scopes outside the Koios state directory
that do not contain it, to prevent the watcher from reacting to its own writes.
Wazuh agent integration is separate.

The Linux dashboard shows the most recent progress for each watcher that
has started. Quiet comparisons update progress without creating duplicate
reports. With the watchdog timer running, a failed watcher or progress overdue
by more than five minutes beyond its interval triggers one alert until progress
resumes. Large comparisons can also cause a delay. Emergency stop pauses the
overdue check. A clean exit is shown as stopped. The watchdog does not restart
watchers or detect a service that failed before registering.

After the normal service installation, install the optional per-baseline watcher:

```sh
cp systemd/koios-sentinel-integrity@.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now koios-sentinel-integrity@BASELINE_ID.service
```

Replace `BASELINE_ID` with an accepted UUID from `integrity list`. Stop/remove that watcher using `systemctl --user disable --now koios-sentinel-integrity@BASELINE_ID.service`. The template limits CPU and memory and provides no privileges beyond the desktop user's existing access.

## Wazuh alerts and preserved rootcheck evidence

Import a **local Wazuh 4.x manager `alerts.json` export** (one JSON alert per line):

```sh
koios-sentinel wazuh import /path/to/alerts.json --source my-test-manager
koios-sentinel wazuh holds
koios-sentinel report REPORT_ID
koios-sentinel report REPORT_ID --redacted
```

Use the same source alias across log rotation to deduplicate identical alerts. The importer accepts the 4.x `rule`, `agent`, `syscheck` and `rootcheck` alert structure. It does not interpret Wazuh 5 ECS records as clean observations: unsupported records are coverage gaps. The [isolated manager test](#isolated-wazuh-manager-test) exercises a real
4.x agent and manager. Production deployment still requires a readable local
manager export.

Imports are bounded to 10,000 lines, 1 MiB per line and 16 MiB total. Input must be a regular file. Malformed, duplicate-key and unsupported JSON records are reported as incomplete coverage. Hitting a size limit stops processing with an error; the remainder is not claimed checked. Completion describes processing this alert export, **not** a clean endpoint or a completed antivirus scan. Valid unrelated alert types are counted as ignored.

Rootcheck indicators are urgent review items, not proof of a rootkit. Their original JSON evidence is stored locally, and the containing report is held beyond normal 30-day pruning. The dashboard's **Preserved evidence** section shows held reports even when they fall outside recent history. Personal paths, host/agent labels, IPs, raw logs, descriptions and hashes are excluded from redacted summaries; only fixed event counts are added.

Investigate suspected compromise from an independently trusted environment. Preserve the original export and review false-positive possibilities before deciding on remediation. Sentinel performs no cleanup, quarantine or reboot. After owner review, release a hold explicitly:

```sh
koios-sentinel wazuh release REPORT_ID --reason "Reviewed from a trusted environment; evidence archived separately"
```

Release restores normal retention and records the reason; it does not declare the device safe. An already-expired report can be removed by the next prune. Once a report is pruned, its deduplication entries also expire, so reimporting a historical source may create a fresh observation. Backups or separately archived exports have their own retention.


## Desktop alerts

Run the desktop session to keep the local dashboard available and deliver interactive notifications:

```sh
koios-sentinel desktop
```

Open the private session link printed by that command for routine reports. The desktop session owns the dashboard port; do not also start `dashboard` on the same port. It checks for pending notifications every two seconds when idle and delivers one popup at a time. Each popup waits up to 65 seconds for a response before leaving the alert available in the dashboard.

Urgent findings and a scan that fails after its retry create alerts in the same transaction as the report. Validated monthly-review responses also create an alert (the monthly collector itself is still pending). Alerts survive restarts; failed desktop delivery backs off. No cloud connection is required. Alerts continue during maintenance mode and emergency stop, even though those controls pause observation/change work as documented above.

Popups offer **View details**, **Remind me later** (15 minutes), and **Dismiss**. View details opens the authenticated local report. The dashboard has the same controls, and can snooze/dismiss even when the desktop notification service is unavailable. A failed browser launch leaves the alert active. Popup text includes the device alias, counts, coverage status and report ID; private filenames and scanner evidence stay in local report details. A dismissal does not delete a report, release evidence holds or approve any action.

```sh
koios-sentinel alerts list
koios-sentinel alerts list --all
koios-sentinel alerts snooze ALERT_ID --minutes 15
koios-sentinel alerts dismiss ALERT_ID
```

Linux desktop delivery requires `notify-send` and a notification server supporting actions. `gdbus` closes a timed-out popup when supported. If the graphical session or notification service is unavailable, the alert stays queued/failed for retry. Delivery is at least once: a crash after display but before saving its outcome can cause a repeat popup. A later dashboard choice overrides an older popup's response. Alert records follow their report's retention, including evidence holds.

The optional desktop user service can be enabled after the normal package installation:

```sh
cp systemd/koios-sentinel-desktop.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now koios-sentinel-desktop.service
```

It follows the graphical session and is not installed automatically. The session must provide its display and DBus environment for browser/notification access. In service mode the private dashboard link is suppressed from the journal; View details opens it from a popup. The tray menu opens the dashboard and provides stop, resume and maintenance controls. Stop the service with `systemctl --user disable --now koios-sentinel-desktop.service`.

Tests include an optional native-client check on a separate DBus session, requiring system PyGObject and `dbus-run-session`:

```sh
/usr/bin/python3 tests/notification_bus_acceptance.py
```

This exercises the installed `notify-send` client and simulated button/close signals without showing a notification on the real desktop. It does not sound the owner's final-completion alarm.

## Monthly configuration evidence (Linux)

`koios-sentinel system collect` saves a read-only snapshot and queues its redacted
summary. It reads existing APT metadata, the visible nftables ruleset, root-device
ancestry, UID-zero/conventional administrator groups, enabled systemd units and
XDG autostart file hashes. It does not refresh repositories, elevate privileges
or change configuration. A missing backend or denied read is missing evidence.
These checks have explicit scope limits and cannot establish complete device
security, all installed software, or every route to administrator access.

Capture a proposed comparison baseline with `koios-sentinel system capture`.
Inspect the returned observations and fingerprint (`system show BASELINE_ID`
can display them again), then explicitly accept within 15 minutes:

```sh
koios-sentinel system accept BASELINE_ID DISPLAYED_FINGERPRINT --accept-missing-evidence
koios-sentinel system check BASELINE_ID
```

The acknowledgement accepts the documented gaps for comparison only; it does
not authorize changes. Acceptance recollects evidence and rejects a changed
configuration. A check compares known evidence with that immutable baseline;
unavailable subchecks do not imply removal or repair. Newly available evidence
is labeled separately. Current collector scopes remain partial even when every
command succeeds. Exit code 2 means incomplete/failed evidence.

The dashboard displays check statuses, limitations and drift. Raw package names,
account names, rules and hashes stay in the private local report; exported review
summaries contain only fixed check names, statuses and change flags. Cloud review
still requires the existing explicit opt-in. A validated monthly AI review uses
the persistent monthly-review alert hook.

Optional `systemd/koios-sentinel-monthly@.{service,timer}` templates run an accepted
baseline monthly with persistent catch-up. Install them only after the normal
application installation and baseline review; instantiate the timer with the
baseline UUID. They are not enabled by this implementation. Baseline comparison
honors emergency stop. Reports retain the normal 30-day retention; accepted
baselines persist until a future explicit baseline-management operation.

## Weekly scans and eligible catch-up (Linux)

The weekly scheduler keeps its due date in SQLite, independently of timer
activation. Configure the intended read-only scope explicitly:

```sh
koios-sentinel jobs configure-weekly /       # broad local filesystem scope
koios-sentinel jobs status
koios-sentinel jobs run
koios-sentinel jobs disable-weekly
```

Configuration makes the first run due immediately; `jobs run` performs it only
when eligible. After an attempt cycle, the next run is due Monday at 00:00 UTC.
Missed weeks coalesce into one current scan. Battery operation, unknown power,
high load, memory pressure, stop/maintenance mode, or another active scanner
leave the job due. Failed scans retry once and use the existing failure alert;
incomplete coverage remains visible. Repeated timer activations do not repeat a
finished weekly run.

Eligibility requires an online system power supply reported by Linux sysfs,
one-minute load no greater than 75% of available CPU count, and available memory
of at least 512 MiB and 10% of total memory. Unknown evidence defers the scan;
there is no automatic “assume plugged in” fallback. The worker checks eligibility
during enumeration and about once per second during scanning. It cancels safely
on stop, schedule disablement, battery/load changes or changed mount exclusions,
preserves partial findings, and leaves cancelled work due for the next eligible
activation. Reads blocked inside the kernel and the bounded scanner version
probe can delay a cancellation check.

Broad scans exclude `/proc`, `/sys`, `/dev`, `/run`, the private state directory,
and remote, pseudo or unrecognized mounted filesystems. On supported local
filesystems the worker maps the private state directory through Linux bind
mounts. A second mount of the directory or a subdirectory is excluded.
When a parent directory is mounted elsewhere, its private subtree is
excluded and public siblings remain eligible. The check covers mount
aliases visible in the worker’s namespace. It cannot detect separate
copies or hard links to individual files. The supported local
filesystem list is explicit in `jobs.py`; tmpfs and unknown FUSE mounts are
excluded. Excluded/unreadable paths count as coverage gaps, never as clean scan
results. Mount evidence is checked repeatedly, but the filesystem is not a
frozen snapshot. Interrupted read-only scans restart from the configured scope;
they do not claim to resume at an exact file offset.

The weekly service template caps CPU at 20% of one core and memory at
3 GiB. The memory cap covers the worker, ClamAV and temporary file data.
It reserves no memory. Large scopes can still reach the cap. Koios writes
the scanner file list incrementally and checks for cancellation every
1,024 paths. If cancelled before ClamAV starts, the report lists the
untouched scopes and the number of files discovered so far.

Run `.venv/bin/python tests/weekly_root_acceptance.py` to check a complete
disposable root on AC power. This uses Bubblewrap with a private mount
namespace, a local ClamAV database and the system Python 3.14+. Only test
files are eligible for scanning. The test verifies private bind exclusions,
tmpfs and runtime exclusions, coverage accounting and duplicate prevention.

To test cancellation on an AC-powered Linux system with Bubblewrap and
local ClamAV definitions, run `.venv/bin/python tests/weekly_power_acceptance.py`.
The test uses a disposable one-file job, waits for the ClamAV process,
then changes a private power reading to battery. It checks that the job
remains due and resumes once using the host’s real AC reading. It leaves
the host scheduler, power settings and pilot database unchanged.

After installing the application, the optional `koios-sentinel-jobs.service`
and `.timer` templates recheck due work every 15 minutes with persistent catch-up
and CPU/memory/I/O limits. They are not enabled automatically by configuration.
The service owns the scanner process group; SIGTERM requests cancellation.
A process lock serializes workers with manual/daily scans. On the next worker
activation, a released lock permits a stale running record to be marked
interrupted; a live worker's record is never reclaimed merely due to age.
If another scanner holds the lock, the daily service logs the conflict and
retries every 15 minutes until the lock clears or a pause is detected.
The watchdog shows `retry_pending` during the wait. Its five-minute
stall check requires consecutive worker samples and starts over after
a missed probe or retry delay. A deferred attempt does not count toward
pilot coverage.

The dashboard shows due dates and deferral reasons. Ordinary CLI/daily scans also
observe emergency stop and maintenance mode during scanning. No update or repair
authority is granted by enabling this observation schedule.

## Weekly idle update planning

On Linux, select one to ten Debian packages or Flatpak references for review.
For example, these commands schedule a check of the acl package, run any
due jobs and display the current schedule.

```sh
koios-sentinel jobs plan-updates acl
koios-sentinel jobs run
koios-sentinel jobs status
```

For a mixed plan, include the installation and full Flatpak reference
from a local inventory. For example, if you have the user installation
of Firefox on x86-64, run the following command.

```sh
koios-sentinel jobs plan-updates acl flatpak:user:app/org.mozilla.firefox/x86_64/stable
```

Each command replaces the selection. Use `system` for the default system
installation and `runtime` for a runtime. Scheduling leaves the separate
[Flatpak remote check setting](#daily-software-inventory) unchanged.
Flatpak planning requires that setting and a successful check for the
installation in the latest inventory, collected within 48 hours.
Missing, stale or conflicting evidence leaves the entry unverified.
An entry with no offer describes the inventory at collection time.
For an offer, Koios checks the full installed and remote commit IDs again.

Planning shares the optional jobs timer described above. If you have
installed the timer and want periodic checks, use
`systemctl --user enable --now koios-sentinel-jobs.timer`. This also checks
any configured weekly scans. Use `koios-sentinel jobs disable-planning` to
stop planning without disabling scans.

A plan starts due and checks load, available memory and owner controls.
All non-manager login sessions must report at least ten continuous idle
minutes through systemd-logind. Missing evidence or resumed activity
defers planning until a later activation. These checks run between package
simulations. Completed passes are due again the next Monday at 00:00 UTC.

Open **Activity log → Weekly update plan** to see which packages need review,
have no cached upgrade or could not be verified. Choose **Review** for one
package to inspect the dependency list, recovery evidence and restart risks.
**Queue for review** rechecks the selected offer and creates a pending five-minute
request only if the fingerprint still matches. Reconfiguring or disabling
planning retires the displayed plan. Prior evidence stays in the activity
log until normal retention expires.
An incomplete pass indicates at least one unverified package. The worker
uses cached APT metadata and can query opted-in Flatpak remotes. It cannot
approve changes or install packages.
Automatic installation of routine updates remains unavailable.

## Daily software inventory

Run `koios-sentinel inventory` to save local package details and print aggregate
counts. Use `koios-sentinel report ID` to inspect installed versions, cached APT
offers, packages marked local and the reboot marker. APT offers remain unclassified
and require review. Snap and Flatpak checks record installed versions.
When Snap packages are present, Koios also reads local snapd change history.
It flags errors, including past failures that a later refresh may have resolved.
Match a change ID with `snap tasks ID` locally to investigate. Package names
and change summaries stay out of redacted exports. These records cannot
establish whether an update is available.
Standalone software, repository freshness and missing backends remain explicit
gaps. No update installation or restart is performed.

**Optional Flatpak checks** are off by default. Use
`koios-sentinel flatpak-checks on` to allow manual and scheduled inventories
to contact configured remotes. Use `status` to inspect the setting or `off`
to disable it. Koios runs [Flatpak remote-ls](https://docs.flatpak.org/en/latest/flatpak-command-reference.html#flatpak-remote-ls)
with `--updates` separately for user and default system installations.
Named installations and ambiguous results retain unknown status. A missing
offer does not establish freshness. Koios requests full commit IDs for up to
eight offers per inventory using `flatpak remote-info`. It limits local
`flatpak info` lookups to 32 per inventory. Each lookup has a three-second
timeout. These extra lookups share a ten-second budget.

Later inventories compare installed commits with the last successful check
for each installation, even with remote checks disabled. Full matches require
the same app or runtime, origin, architecture, branch and full commit ID.
The dashboard separates prefix matches from full matches. If a previously
recorded full ID cannot be checked locally, the result stays unverified.
No Flatpak offer is eligible for automatic installation.

With Flatpak on PATH, run `python tests/flatpak_acceptance.py` from the
development environment to exercise a disposable local repository. The
test installs and updates a file-only runtime under a temporary home.

**Optional Snap Store checks** are off by default. Run
`koios-sentinel snap-checks on` to let manual and scheduled inventories
use `snap refresh --list`. The system Snap client may share installed
Snap metadata with the store. Use `koios-sentinel snap-checks status`
to check this setting or `koios-sentinel snap-checks off` to disable it.
Run `koios-sentinel inventory` for a new report. In **Software review**,
open the report and filter by **Needs review** to see offered versions
and revisions. Snap offers remain unclassified. Only APT offers have a
simulation button. An explicit empty result means no offers were returned
at collection time. Offline, ambiguous or incomplete responses leave the
update status unknown.

The Linux **Software review** panel links to the latest inventory, even
after it leaves the recent report list. It shows cached APT offers, package
configuration issues, definition age warnings and reboot requests. Select
**Review software** and filter by **New or changed offers** to see packages
whose name, architecture, installed version or candidate differs from the
previous successful APT check. The comparison skips unavailable APT readings.
The first successful inventory establishes a baseline. Routine summaries
stay in the dashboard without creating desktop alerts.

**Previous offers** compares installed software with the last successful
offer check for each source. APT matches the package name, architecture
and version. Snap matches the name, version and revision, even when the
current inventory is offline. Each table shows the earlier check time.
An unchanged version is still the one seen at that check. A different
version may be newer or older. A missing or ambiguous entry cannot confirm
installation. A match alone cannot establish who installed the update,
whether configuration finished or whether the application works.

The user inventory timer runs at 09:00 local time with up to 15 minutes of jitter
and persistent catch-up. Stop and maintenance controls pause collection. Exit
codes 1, 2 and 3 indicate partial coverage, failure and paused collection.

## XFCE desktop controls

Click the Koios Sentinel shield in the X11 notification area to open the
authenticated local dashboard. Right-click for the active alert count,
maintenance mode and emergency stop or resume. Stopping cancels pending
action requests. Resuming observation leaves maintenance mode as configured.

The installed user service runs `koios-sentinel desktop --tray`. On XFCE,
install `systemd/koios-sentinel.desktop` in `~/.config/autostart/` and the
matching service in `~/.config/systemd/user/`. The tray helper requires
GTK 3 and PyGObject for /usr/bin/python3. The dashboard and notification loop
can also run without the tray using `desktop` on its own.

## ClamAV definition review

Software inventory records the local engine and definition version, flags
ages over 48 hours and labels missing timestamps as unknown. Choose
**Review definition refresh** in an inventory report to verify the version
again, inspect the FreshClam daemon, timer and last completed one-shot job,
and see the current policy restrictions. The timer can run updates even
when the daemon is disabled.
If the version changed, collect a new inventory. Koios logs the review locally.

Run
`koios-sentinel definition-preview` for refresh scope, urgency and recovery
limitations. Add `--request` for a review-only decision. Approval rechecks
the version and the 48-hour threshold. No repository contact, definition
download, authentication or installation takes place.

Run `koios-sentinel definition-drill` on Linux to exercise offline rollback.
The drill needs temporary space for two copies of the installed databases
and enough memory for ClamAV. It adds a harmless test signature to one
copy and interrupts workers just after activation and rollback. It verifies
file hashes and scans the same marker before and after each switch. It
does not test a repository download or replace system databases.

## Debian package configuration

Software inventory checks dpkg separately from the APT offer list. The local
dashboard shows unpacked, half-installed, half-configured, pending trigger
and reinstallation states. These can be temporary during an active update.
Let that update finish before collecting another inventory. Retained
configuration files after removal are normal. Package names stay local.
The CLI and dashboard recheck dpkg before each APT simulation and stop
if the result is unavailable or any package needs configuration review.

## Preview an APT upgrade

In the Linux dashboard, open a Software inventory report and select **Preview**
next to an APT offer. The dashboard checks both versions against the report,
shows the simulated dependency changes and records the result in local history.
If versions changed, collect a fresh inventory. Preview creates no approval request.
Select **Queue for review** on an APT or ClamAV preview to recheck the plan
and create a five-minute request in **Activity log → Open requests**.
Changes to the plan, an existing pending copy, emergency stop or maintenance
block queueing. This step does not approve, download or install anything.

Run `koios-sentinel update-preview PACKAGE` to inspect the cached candidate,
affected packages, versions and recovery limitations. Add `--request` to record
a simulation-only review request. APT runs with simulation and removal protection.
The preview rejects unsupported transaction output, mismatched package counts,
downgrades of the requested target and missing configuration steps.

For up to 64 installed packages, Koios looks for the expected archive of
each installed version in `/var/cache/apt/archives`. It checks package name,
version and installed architecture against the archive metadata. Expand
**Matched** in the dashboard to see the SHA-256 digest. **Missing** means
the expected filename was absent. **Unverified** covers ambiguous metadata,
unreadable files, symbolic links and archives beyond the 256 MiB total
inspection budget. A match proves neither authenticity nor successful
restoration. No package is downloaded or extracted into the system.

An approval decision on this preview repeats the simulation and compares the
transaction fingerprint, including archive states and digests. Changed evidence invalidates the
request. Use a new preview after invalidation. Denial skips the second probe.
The decision records review only. No install, rollback or authentication runs.

### Test Linux administrator authentication

The Linux bundle includes `org.koios.sentinel.policy` for testing on a
disposable desktop. The user installer does not register system policies.
An administrator must first review the XML and register it with the test
system's polkit authority. The policy denies inactive and non-session
callers and requests administrator authentication for an active session.
It uses [polkit's auth_admin setting](https://polkit.pages.freedesktop.org/polkit/polkit.8.html)
without the retention option.

The policy contains separate test actions for APT and ClamAV. If the test
desktop has an older policy with only `org.koios.sentinel.check-apt`, it
cannot perform `org.koios.sentinel.check-definitions` until the updated
policy is registered. Koios never substitutes one action for the other.

After approving an APT simulation or a ClamAV definition review, run
`koios-sentinel auth-check REQUEST_ID FINGERPRINT` before the request
expires. Read the target, reason and full plan on the controlling terminal.
Press Enter to deny or type `Continue` to request a system authentication
check. Never type a password in the Koios terminal. Only the desktop's
own authentication agent should request it.

The check consumes one attempt, even after dismissal or interruption.
The terminal and agent steps each have a 60-second limit bounded by the
review expiry. Koios rechecks the APT simulation or installed definition
version before showing the plan, again after Continue and after a successful
authentication check. A changed fingerprint requires a new review.
ClamAV checks read local data without fetching definitions.
The interactive step uses system Python with PyGObject. The local worker
checks for stop, maintenance, expiry or changed review details every
quarter second while waiting. It closes a cancellation pipe on interruption.
The helper requests [polkit cancellation](https://polkit.pages.freedesktop.org/polkit/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html)
on the original D-Bus connection with a unique identifier for that attempt.
This cannot guarantee when a particular desktop agent removes its dialog.
Koios discards a late result after a pause, even if work has resumed.
It rejects implicit authorization before the interaction and requires
another challenge afterward. See the [pkcheck reference](https://polkit.pages.freedesktop.org/polkit/pkcheck.1.html)
for the process identity and result codes. Local authorization rules can
override defaults. A checked result does not prove that a password was
typed. This exercise cannot execute an update or issue a reusable grant.

Run `.venv/bin/python tests/polkit_acceptance.py` to check the policy
with Bubblewrap, a private D-Bus and an isolated polkit daemon. This tests
denial outside an active desktop session without prompting the owner.
Run `PYTHONPATH=src /usr/bin/python3 tests/polkit_cancel_acceptance.py`
for a private test authority that checks cancellation on pipe closure and timeout.

Run `bash tests/auth_vm/acceptance.sh` as a regular user to exercise real
terminal prompts in a diskless guest with no network. The script expects
x86-64 Debian-style paths, KVM access, a readable running kernel in
`/boot`, QEMU, cpio, BusyBox, Python 3.14 with PyGObject, D-Bus, PAM and
polkit with pkttyagent and a socket-activated agent helper.

The guest supervisor generates a temporary password after forking the
client and types it into the agent prompt with echo disabled. Expect PAM
errors for the wrong password and unanswered prompt. Look for
`KOIOS_AUTH_OK` and exit code 0. A guest rule requests authentication for
both checks without a desktop session. This leaves the host policy untouched
and does not test graphical prompts or install updates.

### Verify installed versions after a reviewed update

For an approved ClamAV definition review, open **Activity log → Reviewed
updates → Check definitions** or run `koios-sentinel update-verify REQUEST_ID`.
Koios reads the local ClamAV version without contacting a repository. Exit
0 requires a higher database serial than at review and a known age of at
most 48 hours. An unchanged, older, stale or undated database returns 1.
A failed version probe returns 2. The check cannot establish whether the
latest published definitions are installed or a running service reloaded them.

#### Flatpak commit checks

With Flatpak remote checks enabled, select **Preview** on an inventory
offer with full commit IDs. Inspect the installation, origin, app or
runtime reference and both commits. **Queue for review** rechecks the
offer before recording a pending request. The equivalent command uses the
`flatpak_ref` field from the local inventory report.

```sh
koios-sentinel flatpak-preview REPORT_ID user REF --request
koios-sentinel decide REQUEST_ID FINGERPRINT approve
koios-sentinel update-verify REQUEST_ID
```

Use `system` for a system installation or `deny` to decline. Approval
rechecks the installed and offered commits. A changed or unavailable offer
invalidates the request. This review covers one reference. It cannot authorize
an installation, assess permission changes or verify dependencies.

After an external update, **Activity log → Reviewed updates → Verify installed
versions** checks the full commit, origin and reference locally, even with
remote checks disabled. Unavailable or conflicting evidence stays unverified.

#### APT package checks

On Linux, open **Activity log → Reviewed updates** and select **Verify
installed versions** for the plan you reviewed. Expand **Review fingerprint**
to distinguish plans for the same package. Approved APT simulations appear alongside
approved definition reviews. Emergency stop and maintenance
pause checks. The CLI equivalent is `koios-sentinel update-verify REQUEST_ID`
with the ID of an approved APT simulation. Run it after installing through your system updater or
to check what remains pending. It takes one read-only dpkg snapshot and
compares every reviewed package and dependency by name, architecture,
version and configuration status. No installation or rollback is attempted.

Exit 0 means every expected version is installed and configured. Exit 1
means at least one check failed, including a missing dependency, a prior
or unexpected version, an uncertain architecture or unfinished configuration.
Exit 2 indicates a command error. The local activity log records completed
checks and the system reboot marker. An absent marker leaves restart
requirements unknown. A version match cannot establish application health,
who made the change or whether unrelated packages changed. Rechecking
an old review never grants permission to install anything.

## Interrupted recovery drill

Run `koios-sentinel recovery-drill` to interrupt both a change and its restoration
using an isolated database, temporary fixture and synthetic decisions. Each
child exits after writing the file and before recording completion. A separate
restoration decision identifies the original request. After restart, Koios
checks the target and backup before recording both outcomes together. The command
returns the audit sequence and verification results before removing its
temporary workspace. It never accepts a host file target or alters live
approval and stop state. This tests file replacement recovery only.

## Disposable Flatpak rollback

With Flatpak and the OSTree CLI installed, run `koios-sentinel flatpak-drill`.
Koios builds two versions of a file-only runtime in a temporary home. It
backs up the original commit in a separate OSTree archive and checks its
integrity and payload. Each worker exits after deployment and before
recording completion. Koios reopens the journal and reads the deployed
commit and file contents before deciding what happened.

The drill takes its local source repository offline and checks that the
original commit is absent from the installation cache. A separate synthetic
decision permits recovery from the archive. The JSON output includes the
two commits and the temporary audit log. Run
`.venv/bin/python tests/flatpak_drill_acceptance.py` to also check detection
of a damaged archive and an unexpected deployment.

This drill accepts no paths or package names. It covers a disposable user
runtime only. It cannot establish recovery for real applications, user data,
permission changes, dependency updates or interruptions inside Flatpak.

## Disposable Debian package rollback

Run `koios-sentinel package-drill` on a merged-/usr Debian system with
Bubblewrap, unprivileged user namespaces and dpkg available. Koios builds
two versions of a script-free test package. It simulates each change, upgrades
the package, and restores the retained earlier archive. Each worker exits
after dpkg returns and before recording completion. The next process checks
the isolated database, payload and archive hashes.

Two additional runs stop between unpacking and configuration during upgrade
and rollback. An unpacked package remains under review even when its files
match the expected version. Each recovery attempt requires a fresh synthetic
decision bound to the observed package state and transaction stage. Run
`.venv/bin/python tests/package_drill_acceptance.py` to check all three runs.

The sandbox has a read-only /usr, private network namespace and temporary
package root. There is no fallback to host dpkg. Approvals are synthetic
and the drill accepts no package or path arguments. This does not test
interruptions inside dpkg, repository dependencies or maintainer scripts.

## Linux desktop supervisor

With Go 1.24 or newer, run `go -C service test ./...` and
`go -C service build -o ../build/koios-service .`. Install the binary beside
the application venv under `~/.local/share/koios-sentinel/` and copy
`systemd/koios-sentinel-desktop.service.d/supervisor.conf` into the matching
user unit drop-in directory. Reload the user manager and restart the desktop
service. The supervisor starts only the fixed desktop worker and discards its
private stdout. Removing this drop-in, reloading and restarting returns to
direct worker startup. Reopen the dashboard from the tray after a restart
to obtain a fresh session.

## Linux user bundle

Build the dashboard first. With Go on PATH and Python 3.14 plus pip, run
`python3 packaging/linux/build.py`. The architecture-specific archive under
`dist/` includes the Linux Go supervisor, Python wheel, user units and installer.
Run `python3 tests/linux_bundle_acceptance.py` to exercise the archive in a
temporary home without contacting the live user manager.

On a fresh Linux desktop with Python 3.14, venv, systemd user services,
ClamAV with definitions and GTK 3 PyGObject, extract the trusted archive
and run `python3 install.py install` in the extracted directory as the
desktop user. Installation uses the bundled wheel offline. The checksums
detect corruption but do not authenticate the distribution source.

Open **Koios Sentinel** on your desktop to start or reopen the dashboard.
Some desktop environments ask you to allow launching the first time.
Under **Report history**, choose **Scan now** to request a scan of Downloads,
`/tmp` and `/var/tmp`. Choose **Scan frequency** and **Save schedule** for
daily at midnight, twice daily at midnight and noon, or weekly on Monday
at midnight. The timer adds up to 15 minutes of jitter. Changing the
frequency affects only this scan. A weekly schedule can leave gaps in
the seven-day pilot. The separate weekly filesystem job is unchanged.

The dashboard checks the loaded systemd calendar and whether the timer is
active and enabled at login. If the timer is stopped, disabled, customized
or awaiting reload, schedule editing is unavailable. **Scan now** can
still request a manual scan without enabling the timer. After saving a
schedule, Koios checks the loaded calendar and restores its previous
setting if the new frequency cannot be confirmed.

The installer starts the desktop and daily scan, inventory, incident, health
and watchdog timers. It links the XFCE login entry. Weekly scans, monthly
baselines and cloud review require separate configuration. Existing unmanaged
unit files, including the original developer pilot, block conflicting installs.
For managed upgrades run the newer installer with `install`. Use
`python3 install.py rollback` to select the previous application release or
`python3 install.py remove` to remove managed releases and links. Reports,
settings, audit records and unrelated files remain. Rollback switches the
application binaries only. It does not revert database migrations or host updates.

## Windows observation preview (amd64)

Build with Go on PATH using `python3 packaging/windows/build.py`. The unsigned
archive in dist contains a Windows worker, payload checksum and PowerShell
installer. It has been cross-built on Linux. Windows runtime validation remains
outstanding. Use a disposable Windows test account for acceptance.

Install Python 3.14 with `python.exe` on PATH for the desktop viewer.
From the extracted directory in a non-elevated Windows PowerShell session,
run `./install.ps1 install`. The installer registers a limited interactive
daily task for 09:00 with missed-start catch-up. Open the **Koios Sentinel**
desktop shortcut to view reports and request a Defender scan with **Scan now**.
Keep the console open during use. **Scan frequency** and **Save schedule**
select daily or Monday at 09:00. The controls require access to the installed
task and permission to run the bundled PowerShell script.

### Verify a Windows installation

From the same extracted release, run `./install.ps1 verify` while the task
is idle. It compares the installed worker and viewer against the release,
checks the desktop shortcut and scheduled task, then starts a temporary
loopback dashboard with an empty database. It checks that anonymous status
requests are rejected, verifies the web assets and confirms the dashboard
can read the schedule. It does not run a scan or change the schedule.

On the second laptop, also open the desktop shortcut, confirm **Scan now**
produces fresh reports for Downloads and the temporary folder, and inspect
the outcomes. Change **Scan frequency**, save and repeat verification.
Restore the desired schedule. A passing installation check alone cannot
establish that Defender ran or the reports have complete coverage.

### Upgrade or remove the Windows preview

Close the viewer before upgrading. The installer checks the incoming
worker, dashboard, scan controls and web assets before replacing them.
It retains the previous worker and viewer together. Run
`./install.ps1 rollback` to verify and restore both. Missing files or
checksum mismatches block rollback. A worker-only backup from an older
installer requires the original release archive.
`./install.ps1 remove` removes the task and managed binaries while retaining
reports. Checksums detect corruption. Verify the source of the archive separately.

The worker under `%LOCALAPPDATA%\Koios Sentinel\bin` accepts `scan`, `stop`
and `resume`. It requests custom scans of the profile Downloads folder and
user temporary directory with Defender command-line remediation disabled.
Existing real-time protections remain in effect. Command access depends on
local Defender permissions. The worker does not elevate. The stop flag blocks
new attempts and cancels the command process. Defender engine cancellation
has not been verified.

Before each attempt the worker allows 15 seconds for a read-only
[Get-MpComputerStatus](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus)
query. The viewer flags antivirus definitions older than 48 hours at scan
start. Missing, invalid or future timestamps leave age unknown. The scan can
still proceed. Koios does not refresh definitions.

Local JSON reports under `%LOCALAPPDATA%\Koios Sentinel\state\reports` use
the version 2 event envelope. Coverage counts command checks only. Exit 2
requires investigation and does not establish a detection. The worker retries
failed commands once. The archive includes a portable local viewer. From the extracted directory
run `python dashboard.py` with Python 3.14. Keep the console open while
reviewing. It indexes local worker reports every 30 seconds, opens a private
loopback session and displays alerts and pending reviews. The viewer needs
the bundled koios_sentinel folder beside it. It does not upload reports or
start cloud analysis.

While the viewer is running, urgent Defender reports trigger a desktop
popup after import. Install Python with Tcl/Tk support for these windows.
View details opens the local report, Remind in 15 minutes snoozes the
alert, and Dismiss acknowledges it. Closing the window or waiting 60 seconds
keeps the alert visible in the dashboard. No popup action approves changes.
If the window cannot open, the queue retries with backoff. Native Windows
verification and Service Control Manager integration remain pending.

## Isolated Wazuh manager test

From a Linux amd64 checkout with Koios installed, run as an ordinary user.

```sh
.venv/bin/python tests/wazuh_vm/acceptance.py
```

This downloads about 624 MiB from the Wazuh package repository and checks
both SHA-256 digests before extracting anything. For an offline run, pass
`--packages DIRECTORY` containing `wazuh-manager_4.14.12-1_amd64.deb` and
`wazuh-agent_4.14.12-1_amd64.deb`. Allow 4 GiB of temporary space and
3 GiB of guest RAM. The test uses the running Debian-style kernel image
in `/boot`, KVM, QEMU x86_64, BusyBox, cpio, dpkg-deb, curl, Bubblewrap
and ClamAV with local definitions. Set `TMPDIR` to a private directory
on a larger filesystem if needed.

By default the test boots a disposable VM without a network adapter. The agent runs
in a separate filesystem root and connects to the manager over loopback.
A benign marker triggers a test-only Rootcheck rule. A file edit triggers
real-time checksum monitoring. The manager sends two batches of JSON over
the VM serial console. Koios checks the evidence hold, alert queue,
redaction, hashes and replay handling in a temporary database. A separate
network namespace isolates the antivirus scan of the edited file.
The VM omits the indexer and dashboard. The test installs no Wazuh
services on the host and does not count toward daily scan coverage.

### Separate agent and manager guests

Add `--pair` to run two independent kernels and filesystems. Allow 6 GiB
of guest RAM. This mode also needs `modinfo`, the running kernel’s e1000
module and the matching decompressor for xz or zstd modules.

```sh
.venv/bin/python tests/wazuh_vm/acceptance.py --pair
```

A private Unix socket connects the two virtual network cards. Neither guest
has a default route. The manager receives alerts over TCP from the agent
at `192.0.2.2` using a fresh shared key. The test reads new manager records
once per second via the serial console. It checks the agent address,
requires the Rootcheck alert to arrive before the later file edit alert,
and verifies that every batch reached the local database exactly once.
The default paired run keeps the link up throughout the test.

### Wazuh outage recovery

Run `.venv/bin/python tests/wazuh_vm/acceptance.py --outage` to start
both guests and interrupt only the agent’s virtual network interface.
The test records the link state and the file modification time, waits
at least 15 seconds after the edit and restores the link. It requires
a failed connection to the test manager during the interruption and a
new established TCP connection afterward. The agent then edits the file
again. The manager must deliver both events in order, with matching
before and after hashes. Only connection failures to the lab manager
during the interruption are expected. This covers one short interruption with the agent
running. It does not cover an agent restart, queue exhaustion or sustained
operation on a physical laptop.

## Continuous Wazuh 4.x alerts

Run `koios-sentinel wazuh watch /path/to/alerts.json --source test-manager`
for an existing readable local manager feed. The optional
`koios-sentinel-wazuh.service` uses the default manager path and the current
user's permissions. It is disabled by default. Each watched path needs a
stable, unique source alias. The default polling interval is five seconds.

The first poll starts at byte zero. Subsequent polls resume at the last
committed offset. A partial final line waits for a newline. Oversized records
are skipped through their next delimiter. Rotation or a changed checkpoint
restarts reading at zero and records a coverage gap. While running, the
watcher keeps the current file open across polls. After a rename or unlink,
it reads complete alerts in bounded batches through the size seen at
rotation, then switches to the replacement. A partial tail, later writes,
copy-truncation or rotation while stopped may still lose records.
Reconcile archived exports using
`wazuh import` with the same alias. Duplicate detection lasts as long as the
associated report is retained. A missing source generates one failed report
per observed outage. Emergency stop suspends reads. The watcher keeps running
during maintenance so urgent evidence can still be preserved.

## Observe a foreground application

Use a local label followed by the executable and its arguments. This example
runs a program that deliberately returns code 1 and creates an incident.

```sh
koios-sentinel watch-app "Exit test" -- /usr/bin/false
```

Koios starts the requested program once with your usual permissions,
terminal and file creation mask. It waits for that process only. Launchers
that detach or hand work to an existing window can exit before the actual
application. Choose programs where a nonzero exit usually indicates failure.
For example, a search tool can return 1 simply because nothing matched.

A nonzero exit or unexpected signal triggers local diagnostics. Repeated
failures for the same incident share an alert. The command returns the
program's code or 128 plus the terminating signal number. Successful exits
and termination by SIGINT, SIGTERM, SIGHUP or SIGPIPE are quiet. Emergency
stop suppresses diagnostics without terminating the program. Koios never
restarts it. The local report includes the label and exit evidence, omitting
arguments, output and crash dumps. Shell history and OS process listings
can still expose command arguments.

### Permission failures

When the operating system refuses to start the selected program, Koios
returns 126 and records a launch denial under the local label. It does
not change permissions or retry. For a program that starts and reports
access errors through a documented exit code, supply that code with
`--permission-code` before the label. An exit code alone cannot prove
which permission failed.

When a watched process exits and triggers diagnostics, Koios checks up to
256 visible AppArmor denial records from the kernel journal during the
last ten minutes of the run. It counts matches for the direct process ID
and time window. The report excludes IDs, audit lines and paths. A denial
may be unrelated to the failure. Child processes, delayed records and
other permission systems can be missed. Missing or unreadable evidence
appears as unavailable.

### Connection failures and repeated timeouts

For a program that returns 7 on connection failure and 28 on timeout, use
the following pattern. Choose codes documented by your application. Put
the options before the local label and repeat a flag to map multiple codes.

```sh
koios-sentinel watch-app --connection-code 7 --timeout-code 28 --dependency "Office share" Files -- /path/to/client
```

A connection failure starts diagnostics immediately. The first timeout
stores only the local label, dependency and time. A second consecutive
timeout for that pair within ten minutes starts diagnostics. Another
observed result resets the count. Expired markers are removed at the next
observed exit or history cleanup. Koios does not impose a time limit on
the process or retry the operation. Use the same dependency label for
related applications to help group incidents. These mappings do not
prove a network outage.

Use `--discovery-code` with `--dependency` for a dedicated device discovery
command. Koios interprets that dependency as a remote peer even for the
label **Printing**. A generic failure code alone cannot identify a DNS or
discovery problem. Check the original tool output before drawing conclusions.
The isolated test `.venv/bin/python tests/native_discovery_acceptance.py`
uses Bubblewrap, lpstat and smbclient with a missing name and no external
network access. It submits no print jobs and mounts no shares.

## Linux service failure evidence

The failed-services poll checks up to 100 failed user services. It records
recognized systemd failure reasons and matching main-process exit codes or
signals locally. Duplicate observations of one invocation skip repeat probes.
Out-of-memory kills can share an incident across applications when available
memory is also low. A timeout alone does not establish a network outage.
Popups use fixed explanations. Koios does not read crash dumps or restart
failed services.

To catch services that recover between polls, the same command checks the
latest 100 visible user-manager failure events from the last ten minutes
of this boot. It requests unit names, invocation IDs and failure reasons
from the systemd journal. Message bodies and command lines are excluded.
Reports distinguish the failure time from the later diagnostic readings.
A service may already be running again. Limited journal access, bursts of
failures, long gaps between polls and unsupported manager paths can leave
gaps. An empty result does not prove that no service failed.

Open an incident and choose **Retry diagnostics** to collect new local
readings. For a user service, Koios also checks its current state. The
timeline preserves the earlier report and shows changed readings. A recheck
does not extend the ten-minute grouping window or create a new alert.
It cannot confirm recovery of the original operation. It never replays
that operation, contacts the device alias or restarts the service.

## Local print queue checks

Select **Printing** under **Missing a device or shared service?** and enter
the CUPS queue name as the alias. Koios reads queue acceptance from the local
CUPS socket and matches the name in memory. Retry diagnostics repeats the
lookup. A queue can accept jobs even when the physical printer is offline.
No print job is submitted. The alias is never passed to lpstat. A missing
client or unrecognized response leaves the check unavailable.

## Review a ClamAV quarantine proposal

Use `koios-sentinel report REPORT_ID` to inspect a local scan. The command
`koios-sentinel quarantine-preview REPORT_ID 1` checks the first finding.
It accepts owner-controlled, single-link regular files under ~/Downloads
up to 16 MiB and rejects symlink paths. It sends the bytes to local ClamAV
for another scan and records the exact file identity, digest and proposed
destination in the preview. A failed or different detection stops review.

Add `--request` to record an expiring review. Approving with `decide`
repeats verification and invalidates changed evidence. This is an observation
mode proposal only. No file is moved, deleted or restored.

## Owner-directed quarantine and restore on Linux

The vault is disabled by default. After reviewing seven prior local days
with usable daily scans, the owner can opt in with `koios-sentinel vault enable`.
This enables single-file requests only. It does not enable automatic repairs.
The pilot count can include incomplete scans. Review their gaps first.

1. Run `koios-sentinel vault request REPORT_ID 1` for the first detection.
   Review the file, digest, risk, destination and requested permissions.
2. Run `koios-sentinel decide REQUEST_ID FINGERPRINT approve` or use `deny`.
3. To perform the approved move within five minutes of the request, run
   `koios-sentinel vault apply REQUEST_ID FINGERPRINT`. Each approval works once.
4. Use `koios-sentinel vault list` to inspect the journal. It checks interrupted
   moves without repeating them. Investigate any `review_required` entry.
5. To return a file, use `koios-sentinel vault restore-request QUARANTINE_REQUEST_ID`
   and repeat steps 2 and 3 with the new ID and fingerprint. Restore only
   after independently investigating the detection.

Quarantine first sets owner-read-only permissions, then moves the file
into a private directory on the same Linux mount. During planning and
again before the move, Koios checks the mount IDs of the file and both
parent directories using `/proc/self/fdinfo`. It refuses a cross-mount
move even if the device numbers match. Unavailable mount information
also prevents a move. If interrupted before
the move, the file can remain read-only in Downloads. Run `vault list`
and inspect `audit` for the verified source mode before deciding what to do.
Koios never automatically restores execute permissions. Restoration requires the original path
to be free and sets owner read/write permissions without execute bits.
A move cannot revoke existing open handles or protect against malicious
processes running as the same user. Vault files and their recovery journal
persist beyond normal report pruning. No automatic deletion occurs.
`koios-sentinel vault disable` cancels outstanding vault decisions.

With the Linux watchdog timer enabled, each pass checks up to four unfinished
vault entries. An active move holds a lock so the watchdog leaves it alone.
After interruption, verified outcomes appear in report history. Uncertain
outcomes also raise an alert. Open the local report to inspect the source,
destination and any verified source permissions. Recovery checks can run
during emergency stop and never retry a move.

## Check recent outbound firewall blocks

For **File sharing** or **Other device**, enter an IPv4 address, IPv6 address
or hostname as the device alias. Koios looks up names in `/etc/hosts` without
sending DNS queries. It counts distinct matching addresses and checks all
of them against up to 256
recent UFW block records in the current boot's kernel journal. Only outbound
traffic from this host in the last ten minutes counts. Retry repeats the
lookup with a new time window. Unmapped names and scoped IPv6 addresses skip the firewall check. Printing uses the queue name instead.

A match cannot identify the sending application. Zero matches cannot rule out
a block. Missing, empty or unreadable logs leave the reading unavailable.
The local report groups matching TCP and UDP blocks by destination address,
protocol and port. Blocks without a usable port still count toward the
total. Duplicate destination or direction fields make the reading unavailable.
Koios excludes raw log lines, source ports and interface names. Destination
details stay out of cloud review. The diagnostic check does not contact the
peer or change firewall rules.

## Windows package acceptance

The manual **Windows package acceptance** workflow builds a ZIP on a Windows
runner and exercises its worker, local dashboard and popup controls. It uses
a temporary profile and a stand-in Defender executable. The worker can still
read the host's signature timestamp. The workflow does not register tasks,
install the application or send test files to Defender.

After building the ZIP, run `python tests/windows_worker_acceptance.py` to
check the retry limit, interruption during a scan, persistence of the stop
flag, resume and report ingestion. On Windows this runs the packaged EXE.
On Linux it builds the same entry point for the host. Neither run establishes
real Defender coverage or verifies Task Scheduler on a second laptop.

## Linux dashboard controls

**Emergency stop** immediately records a stop request and cancels pending
and approved action requests. Running scans halt at a safe check.
**Start maintenance mode** pauses nonessential work while keeping alerts
available. Both controls persist across restarts and work independently.

Confirm **Clear emergency stop** or **End maintenance mode** to release
the corresponding pause. If another stop occurred after the dashboard
loaded, refresh and check the latest state. Clearing a stop does not
restore cancelled approvals. Changes appear in the activity log.

## Windows emergency stop

Use the worker and viewer from the same release. In the local Windows
dashboard, **Emergency stop** signals an active Koios scan to halt and
blocks new scans across launches. This leaves Windows real-time protection
unchanged. Wait for the worker to exit, then select **Resume scans** and
confirm. Resume allows the next scheduled run. It does not start a scan.

The worker holds an exclusive handle to `state/worker.lock` during a scan.
Overlapping scans and early resume attempts are refused. The file remains
after exit and does not need removal. The dashboard logs successful
control requests in the activity log.

## Offline device check-ins

Open **Devices** on the sending laptop. Choose a unique alias such as
`Laptop-1` and select **Download status**. Transfer the JSON file privately
and choose **Import status file** on the receiving dashboard. Nothing is
sent automatically. Each device retains its own approvals and controls.

The file contains the alias, schema version, creation time, stop and
maintenance flags, outstanding review count, and latest antivirus scan
start time and status. It omits report IDs, paths, hostnames, findings
and review text. Avoid personal details in the alias. Files are unsigned
and unencrypted. Only import files from a trusted source.

The last check-in shows when the file was created. It cannot establish
current connectivity or safety. Snapshots over 24 hours old are marked
and those older than 30 days expire when the view is accessed. A newer
file replaces the previous snapshot for the same case-insensitive alias.
Up to 32 aliases are stored locally. **Forget** removes the imported copy
without affecting the original file or the sending device.

## Ask Koios

Open **Ask Koios** to ask short questions about this device. The browser
uses fixed rules, recent local reports and dashboard counts. No API key or
cloud login is needed. Answers reflect the dashboard data at the time of
the question. Use **Refresh** before asking again if conditions changed.

- Ask “How did my last scan go?” followed by “What was skipped?” to see
  counts by reason. Open the linked report to inspect paths.
- Ask “What needs review?”, “Why are scans paused?” or “What files changed?”
  to see queue counts, pause settings or the latest integrity summary.
- On Linux, ask “What updates are available?” then “Which ones?” to see
  up to eight cached APT offers. Use “Preview update for PACKAGE” with the
  exact package name or “Preview definition refresh” for ClamAV.

The browser keeps up to 12 exchanges until you clear the chat, leave the
tab or reload. Report lookups and previews use the authenticated local
dashboard. Previews send the report ID and, for APT, the package name.
Successful previews leave an activity record even after clearing chat.
Chat cannot approve, install, quarantine, restore or run commands.

## Remember incident outcomes on Linux

In an incident report, choose a step you already tried and record whether
the original operation worked afterward. A diagnostic recheck alone cannot
establish recovery. **Correct outcome** replaces the current answer for that
application, symptom and dependency within the incident. The activity log
retains the correction. No command runs and no approval is created.

When the same application, symptom, dependency and diagnostic grouping
recur in a later incident, Koios shows the earlier counts for each step.
It suggests a step only when the operation worked afterward in more than
half of those recorded cases. Even one report can meet that threshold.
The counts describe observations and cannot establish causation.

The history stays in the local database and follows retention of the
report associated with the outcome. Cloud review summaries and device
check-ins omit the outcome records.

## Optional Avahi lookup on Linux

This policy starts disabled. After seven prior local days with usable
scheduled scans, the owner can allow an IPv4 lookup for **one** exact
lowercase `.local` hostname. The name can become visible on the local
network. Use this only on a trusted network. Avahi must be available.

```sh
koios-sentinel discovery-refresh preview desk.local
koios-sentinel discovery-refresh enable desk.local --allow-local-network-query
koios-sentinel discovery-refresh status
koios-sentinel discovery-refresh disable
```

While enabled, a new **File sharing** or **Other device** discovery
diagnosis for that exact alias invokes Avahi. A different name replaces
the previous authorization when enabled. Local queue checks, other aliases
and **Retry diagnostics** never trigger this lookup. For a watched program,
a mapped discovery failure can trigger the approved lookup only when you
also pass `--allow-discovery-refresh` before the label **Printing**,
**File sharing** or **Other device**. This flag grants no ongoing access. Emergency stop and
maintenance prevent new attempts. An in-flight lookup can finish.

Koios allows one lookup sequence per incident and hostname. Each attempt
has a five-second timeout. An unavailable response allows one retry.
Unexpected output stays unverified. An interrupted sequence stays
unconfirmed and is not replayed. The activity log records the policy,
attempts and results without the returned address. A successful answer
may come from cache. It does not verify a file share or replay a failed
operation. Use the incident outcome form to record actual recovery.

## Review and withdraw local requests

Open **Activity log → Open requests** on Linux. The earliest deadlines
appear first. Expand **Exact action and fingerprint** to check the target,
parameters and reason. **Deny request** rejects only that pending request.
Closing the confirmation leaves the request unchanged.

**Revoke unused approval** withdraws one approved quarantine or restoration
before a worker claims it. If the worker already claimed the approval,
review the file move journal. Revocation cannot undo a completed move.
A restoration requires a separate request. The dashboard does not approve
or execute these actions.

The CLI provides the same controls. Replace the placeholders with the
values from the displayed request.

```sh
koios-sentinel requests --page 1
koios-sentinel decide REQUEST_ID FINGERPRINT deny
koios-sentinel revoke REQUEST_ID FINGERPRINT
```

Expired requests drop out of the open list immediately. The Linux watchdog
records expirations of pending requests and unused file move approvals in
the local audit log. Approval checks enforce the deadline independently.

## Assess ClamAV findings during the pilot

On Linux, open a scan from **Daily pilot** or **Report history**. Use the
selector under each finding to record **Possible false alarm**, **Security
concern** or **Unreviewed**. Each change saves immediately. Reopen the
report if another tab has already changed a label.

The pilot counts detections across all attempts, including retries. The
same file can appear more than once. Manual and weekly scans stay outside
the daily totals. An assessment records your judgment only. It cannot
declare a file safe, silence an alert, change the pilot eligibility check
or authorize a quarantine. The local audit records the report ID, finding
number and label. Labels stay out of cloud summaries and device check-ins.

## Record pilot recovery checks

Run `koios-sentinel pilot-drill` on Linux to exercise file restoration,
Debian package rollback and ClamAV database rollback in sequence. The
individual drill prerequisites above still apply. Choose an idle period
between scans. The suite holds the scan lock and checks for emergency
stop and maintenance between drills. An active drill can finish first.

**Daily pilot** and `koios-sentinel pilot` show the latest run and its
timestamp. A worker that disappears without recording completion leaves
an interrupted result. Rerun the suite explicitly to collect new evidence.
The local activity log retains progress and final summaries. Only the
isolated fixtures receive synthetic approvals. Results do not enable
changes, count toward daily scan coverage or prove live system recovery.

## Missed daily scan test

Run `.venv/bin/python tests/manager_restart_acceptance.py` on Linux with
systemd user scopes, delegated cgroup v2, Bubblewrap namespace support,
`/usr/bin/python3` and ClamAV with local definitions. Add `--record` to
save a successful summary in the local audit log and pilot dashboard.

The test stops an isolated user manager before an eight-second deadline,
then starts a replacement after the deadline. It checks that one offline
fixture scan completes and a third manager starts without repeating it.
The test timer uses one-second accuracy and zero jitter. It leaves the
desktop timer unchanged and contributes no days to the live pilot.

## Test discovery recovery in isolation

Run `.venv/bin/python tests/avahi_recovery_acceptance.py` on Linux with
Bubblewrap, unprivileged user namespaces, iproute2, D-Bus, avahi-daemon
and avahi-resolve-host-name. The test uses a private network namespace,
a dummy interface, a private bus and temporary state. It first checks
that an unauthorized lookup cannot run. A separate fixture simulates
pilot eligibility and starts an Avahi daemon between the failed lookup
and Koios's single retry. The test verifies the exact answer, one alert
and no further lookup on a second related failure or diagnostic recheck.
It does not enable discovery on the desktop or test a physical printer.
