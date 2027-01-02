# Implementation and rollout evidence

Source: the owner's Koios Sentinel implementation plan, dated 29 December 2026. The PDF is a design reference, not evidence that any rollout or approval has occurred.

## Implemented: Linux scan foundation

- Python CLI and installable console entry point.
- Read-only ClamAV scanning with explicit scope, signature age, detections, skipped paths and errors.
- Separate completed/incomplete/failed coverage states; unknown or stale signatures raise warnings.
- SQLite report history, pending review records, count-only redacted exports, 30-day pruning.
- One retry for failed scans, process locking, persistent emergency stop for subsequent scans.
- Daily user systemd service/timer templates with persistent catch-up, resource limits and private output handling.

## Validation (latest checks: 30 December 2026 local time)

- Eighty-eight Python tests and eight Chromium browser tests passed, including timeout findings, privacy, stop/retry and retention behavior.
- Actual ClamAV 1.4.7 scanned a benign text file and an empty file: completed, 2/2 files, no findings, signature age approximately 21 hours.
- Real unreadable-file check passed: incomplete coverage, one scanned file and one skipped file. Missing-scanner check passed: failed, no files claimed scanned.
- Editable package installation and CLI entry point are checked locally.
- Timer templates are validated with systemd-analyze using the checkout executable path; production installation and timer activation are separate operations.

## Implemented: action review foundation

- Strictest-rule classification for a fixed set of operations; unknown commands rejected.
- Exact preview fingerprints, expiring requests, separate approve/deny records and local audit history.
- Changed/expired/repeated decisions rejected; emergency stop cancels outstanding requests.
- Persistent maintenance mode and 30-day audit/request pruning.
- No execution grant, elevated helper or maintenance adapter is implemented. Approval records alone cannot change the host.

## Implemented: offline React dashboard

- Bundled React UI for scan history, local coverage/finding details, pending reviews and audit history.
- Loopback-only HTTP API with per-process bearer token, strict Host/Origin checks, no-store responses and restrictive content security policy.
- Authenticated alert acknowledgement endpoints; no host-maintenance/approval endpoint or external page requests. Scanner text renders as text, not HTML.
- Browser tests verify navigation, report evidence, offline requests, token handling and mobile layout. API tests verify authorization, cross-site rejection and traversal rejection.

## Implemented: subscription-backed review queue

- Codex CLI adapter using ChatGPT sign-in; API keys are neither required nor inherited by the subprocess.
- Explicit opt-in, redacted exports, strict response schema, advisory-only suggestions and manual ChatGPT import/export.
- Durable queue leases, one active reviewer, exponential retry/provider backoff, stale-worker rejection and interruption recovery.
- Dashboard review results and failure/retry states; optional hourly user timer templates.
- Local Codex CLI 0.180.0 is installed and reports ChatGPT sign-in. Actual feature-list inspection confirmed the requested tool-disable overrides are accepted. A subsequent live test used one synthetic monthly report. No pilot reports were uploaded.
- Stub-process tests verify payload redaction, CLI flags, API-key exclusion, timeout, failures, schema rejection and successful persistence. Live model behavior/runtime isolation remain rollout checks, not proven by the stubs.

## Implemented: local file-integrity observations

- Shared version-2 observation envelope alongside existing version-1 scan reports.
- Bounded regular-file hashing, ownership/mode/mtime comparison, explicit baseline capture/acceptance, freshness/recheck gates and audit entries.
- Readable-directory deletions distinguished from unreadable or missing scope; change counts exported without paths/digests.
- Optional polling watcher with per-baseline locking, duplicate suppression and emergency-stop pause/resume; user service template with resource limits.
- Dashboard renders integrity coverage and local changes; browser fixture uses a real temporary baseline and changed file. A separate CLI acceptance run verified capture, explicit acceptance, an initial watcher observation and a subsequent detected file change. The instantiated service template validates with the checkout executable.
- This does not replace the planned Wazuh real-time/rootkit integration or prove host trust. Live system baseline selection remains an owner setup step.

## Implemented: Wazuh export ingestion and evidence holds

- Bounded local Wazuh 4.x alerts.json imports with explicit coverage/error counts and strict schema checks.
- Rootcheck and file-integrity findings, local original evidence, content deduplication by stable source alias and atomic report/queue/dedup writes.
- Suspected rootkit reports automatically held beyond normal retention until explicit owner release; audited release reasons and held-evidence dashboard section.
- Redaction tests exclude source/agent names, IPs, paths, descriptions, raw logs and hashes. Malformed and unsupported/new-format records are incomplete coverage, not a clean endpoint.
- Unit/browser fixtures validate the importer and evidence display. A separate CLI acceptance run verified import, hold creation, duplicate suppression and explicit release. No Wazuh manager/agent has been installed or connected; live integration, 5.x format support and real-time forwarding remain outstanding.

## Implemented: persistent interactive alerts

- Transactional alert enqueue for urgent findings and a failed retry; monthly-review completion hook.
- Leases, snooze/dismiss state, failed-delivery backoff, stale-callback protection and preservation across restarts.
- Desktop session owns dashboard and popup dispatcher; buttons open local details, snooze or dismiss. Alerts continue during maintenance/emergency stop and cannot authorize actions or remove evidence holds.
- Authenticated, bounded dashboard acknowledgement API with Host/Origin checks and bearer token; browser tests verify snooze persistence, dismissal and popup report links.
- Native notify-send acceptance passed on an isolated DBus for all three actions and passive close. The real desktop advertises action support. No popup or alarm was sent to the real desktop during these tests.
- Desktop CLI acceptance verified authenticated startup with an empty queue and clean shutdown; the graphical-session service template validates with the checkout executable. Tray controls and complete live desktop-session rollout validation remain outstanding.

## Implemented: monthly configuration comparison

- Unprivileged Linux snapshots of cached APT updates, visible nftables rules, root encryption mapping, conventional administrator membership and systemd/XDG startup evidence.
- Explicit partial/unavailable scope, stable firewall counters, bounded command/file reads, immutable baseline previews with freshness and recollection checks, explicit missing-evidence acknowledgement.
- Monthly comparisons distinguish drift, newly available evidence and unavailable subchecks. Private evidence stays local; redacted review summaries expose fixed category statuses and change flags only.
- Dashboard coverage and drift display; optional monthly persistent timer templates, not enabled. Accepted baselines survive report retention; unaccepted drafts expire and are pruned.
- Ten additional Python tests and one browser test passed. A real read-only host snapshot produced incomplete coverage: four partial checks and unavailable firewall evidence. No host baseline was accepted and no report was uploaded. Monthly timer templates validate with the checkout executable; actual monthly activation/catch-up remains a rollout check.

## Implemented: eligible weekly observation jobs

- Durable due dates, missed-week coalescing, AC/load/memory gates and persistent deferral reasons; opt-in weekly scope configuration and 15-minute systemd eligibility timer templates.
- Broad local-filesystem scope with explicit remote/pseudo/unknown mount exclusions and honest coverage gaps. Runtime eligibility/mount checks cancel scans, preserve partial findings and keep work due.
- Shared process locks prevent overlap with manual/daily scans. Worker death is reconciled only after acquiring the worker lock. Failed scans retry once; cancellation does not produce a false failed-retry alert.
- Dashboard due/deferred state; SIGTERM cancellation for the scheduled worker and emergency-stop/maintenance checks during ordinary scans.
- Fifteen added Python tests cover eligibility, catch-up, interruption, process termination, exclusions, failed retry and active CLI emergency stop. A real scheduled ClamAV run on a benign local-disk file completed with 1/1 checked and no findings; repeat invocation was not due. A runtime-mount fixture was correctly excluded as incomplete coverage. Scheduler service/timer templates validate with the checkout executable.
- No live broad scan schedule was enabled. Real suspend/reboot catch-up, battery unplug/replug, resource use during a full-filesystem scan and seven-day observation remain rollout gates. This is not the independent stalled-job watchdog or a complete hardware-health monitor.

## Owner completion notification

The owner requested an audible alarm when the entire project is finished and verified. A local `koios-completion.path` unit is active, watching `~/.local/state/koios-sentinel/completion.ready`. Its helper sends a desktop notification and plays the system alarm, then records results in `completion-signal.json`. No readiness marker has been created and no alarm has been triggered. Create that marker only after the full completion audit passes; intermediate commits do not count as completion.

## Required observation evidence (not yet completed)

- [x] Installed the wheel from 9605605 in the user application venv and enabled the persistent daily user timer on 30 December 2026. Scope includes Downloads, /tmp and /var/tmp. The installed service and timer passed systemd verification. The first manual service activation was observed running on AC. Confirm its stored report separately. The next timer activation was scheduled for 31 December at 00:07 PST. Cloud review remained disabled.
- [x] Reinstalled the offline wheel after 8767f2e and compared all 37 packaged files byte for byte against the checkout. This restored the missing Defender importer. The desktop served the current dashboard after restart.
- [ ] Collect seven genuine daily reports and review coverage/resource use.
- [x] Verify a missed activation catches up after a real manager restart. Tested with isolated systemd user managers. Physical reboot and suspend remain unverified.
- [x] Verified findings and repeated scan failures through the durable queue and native notify-send on a private D-Bus. The first failure stayed silent, the urgent finding arrived before the failed retry, and both dismissals persisted. Live desktop presentation remains unverified.
- [ ] Verify live Codex response and isolation boundaries, then offline-to-online review recovery through the real provider.
- [ ] Validate live weekly AC-only broad scans, battery transitions and eligible-job deferral; implementation and isolated/real-small-scope checks are complete.

## Remaining implementation

1. Extend the policy/audit foundation with adapter-verified facts, atomic single-use execution grants and crash reconciliation. No privileged executor until fresh OS authentication and interruption handling are validated.
2. Verify ongoing Wazuh forwarding on separate endpoints and add 5.x format support. The isolated 4.x manager and agent test covers Rootcheck, real-time file changes and offline scanning.
3. Add tray controls and validate live desktop session/notifications. Persistent interactive alert delivery and dashboard controls are implemented. The Codex review adapter, durable retry queue and validated responses are implemented; live-provider integration and unattended operation remain to be verified. No actual device reports have been uploaded.
4. Complete software inventory, health and diagnostics; incident grouping across apps. Scoped monthly baseline comparison and missing-evidence reporting are implemented; broader backend coverage and live scheduled rollout remain outstanding.
5. Preview/recovery workflow, maintenance mode, durable interrupted-action handling, watchdog; named routine operations remain disabled until explicit owner enablement after the pilot.
6. Update adapters and approval-aware application, fresh polkit authentication, rollback tests on a disposable system.
7. Go service, Windows Defender adapter/installers, second-device installation/offline/removal/rollback tests, optional minimal central status view.

Do not mark the project finished based solely on unit tests. The seven-day observation, interactive OS authentication, external test-manager integration and second-laptop rollout require actual evidence. Keep observation mode enabled until the owner chooses specific routine actions.

## Daily pilot evidence

The installed CLI and daily worker now support `koios-sentinel pilot`. This local seven-calendar-day view counts each day once when a daily service invocation checked files and finished with complete or incomplete coverage. It groups retries by invocation start day and shows gaps, failures, signature age, duration and cumulative service CPU and memory peak when available. Inspect incomplete reports before assessing coverage. Failed, deferred, empty, manual CLI and weekly scans do not count. Starting the daily service manually counts as a service invocation. Timer catch-up needs separate evidence.

The initial 30 December scan started before this instrumentation was installed and cannot be counted automatically. The installed CLI and pilot module were updated individually during that scan. The other installed modules remain from the 9605605 wheel. The two new pilot tests bring the passing Python suite to 90.

## Independent scheduled worker watchdog

The installed user timer first ran successfully at 11:23 PST on 30 December 2026. Its journal showed the daily scan running and the optional weekly and cloud services absent. The pilot installation now also includes the updated CLI, alerts and watchdog modules. All 93 Python tests passed.

The timer invokes `koios-sentinel watchdog` each minute. It samples the daily scan, weekly scan and review services through the user manager. A failed invocation or five minutes without a CPU counter change creates one urgent local report, review queue entry and persistent alert per invocation. Monitoring continues during maintenance and emergency stop. Desktop delivery requires a running desktop session. The watchdog never restarts workers.

CPU inactivity is a heuristic. I/O waits may trigger a warning and a busy loop may escape detection. Monitoring gaps over 150 seconds reset the inactivity window. Missing accounting is reported as unavailable. Manual processes, monthly instances and services that fail and reset between samples remain outside this check.

## Daily inventory pilot

Installed and enabled the inventory user timer and added the service to watchdog
sampling. On 30 December the installed service recorded 3,441 packages across
APT and Snap with 125 cached offers requiring review, 75 packages without a
verified updater and 33 with unknown update availability. Flatpak was unavailable.
The stored report correctly marked coverage incomplete. The next timer activation
was scheduled for 31 December at 09:04 PST. All 96 Python tests passed.

Remaining work includes Snap and Flatpak offer checks, unmanaged software discovery,
freshness and security classification, approval and rollback. No updates were installed.

## Hourly Linux health monitoring

Enabled the persistent hourly user timer on 30 December and added its worker to watchdog checks. The installed service recorded 15 temperature inputs, one battery and 87 process-name groups after correcting a loss of CPU and memory data when disk counters were inaccessible. SMART and aggregated per-app disk figures were unavailable under this service. The report shows incomplete coverage. All 101 Python tests passed.

Use `koios-sentinel health` for an immediate sample and `koios-sentinel report ID` for local readings. A short interval samples current-user processes by kernel name, PID and start time. Shared memory can be counted repeatedly and unrelated apps may share a name. Disk figures are byte deltas where both samples are readable. Sensor trends compare with the median of matching readings in the prior 24 reports after three samples. Device replacement can invalidate a comparison. Critical sensor thresholds and failed SMART status trigger urgent findings. No privileged probe or corrective action runs. The rolling comparison still needs sustained observation on the installed host.

## Local health and inventory dashboard

Installed the rebuilt dashboard assets for the Linux pilot. Inventory details
default to cached offers awaiting owner review when present. Search, status
filters and pagination expose the remaining package records. Health details
show sensor thresholds, median changes, battery capacity, SMART evidence and
sortable application usage. Unavailable counters are distinct from zero.
All ten Chromium tests passed, including inventory filtering and mobile health
coverage. The dashboard remains read-only for packages and device settings.

## XFCE pilot tray

Installed and started the user desktop service with an XFCE login autostart entry.
The running GTK helper reported an embedded icon. The loopback status endpoint
rejected unauthenticated access with HTTP 401. All 103 Python tests passed,
including GTK menu actions on Xvfb and persisted policy controls. A separate
virtual display check opened the native popup. No live stop or resume action
was issued against the running pilot. Login restart and user interaction still
need verification. GTK 3 StatusIcon is deprecated and requires a compatible
notification area. Wayland support remains unverified.

## Local application incidents

The user timer samples failed systemd user services every two minutes. An isolated
transient service failure produced one report on first observation and none on
the next poll. The test unit was cleared. The detector verifies invocation identity
and current failed state. It skips Koios services covered by separate monitoring.
A user service that recovers between polls can escape detection.

Use `koios-sentinel diagnose printing discovery --dependency office-device` to
record a symptom. Matching shared dependencies, down links and memory pressure
can group related observations within a sliding ten-minute window. The dashboard
links immutable reports and the first observation queues one alert. Each report
queues aggregate review evidence. Tests cover privacy, unrelated incidents,
outage grouping, expiry, service deduplication and timeline navigation.
107 Python tests and 11 Chromium tests passed.

Only failed user services are collected automatically here. Application-specific
error hooks, DNS and firewall evidence, recovery actions and outcome verification
remain outstanding. Grouping is provisional and never authorizes a repair.

## APT simulation and decision recheck

Installed the CLI, policy and update preview modules. An unprivileged simulation
of dictionaries-common showed 1.31.4 to 1.31.5 and an administrative policy
hold. A second simulation requiring package removals was rejected. No owner
decision was entered on the live host. 112 Python tests passed, including
changed dependencies, unrecognized transactions and emergency stop.

APT metadata freshness, security classification, origin trust, restart impact
and restoration remain unverified. This preview is simulation-only. Live
execution grants, crash reconciliation for mutations and fresh OS authentication
remain outstanding.

## Initial daily service result and recovery drill

The manually started daily service on 30 December 2026 ran from 11:20:36 to
11:36:47 PST. Its invocation ID and report ID were verified locally against
systemd and SQLite. Scope matched Downloads, /tmp and /var/tmp. The report
predates automatic pilot tagging and stays separate from the rolling counter.
It recorded 923 checked files among 1,031 discovered, zero detections and
incomplete coverage. There were 108 ClamAV limit results plus 21 permission
denials and two excluded special files. Signature age was 12.93 hours.
Peak cgroup memory was 2,051,604,480 bytes with 485.7 CPU seconds and 970.9
elapsed seconds. The service accepted exit 2 as expected for incomplete
coverage. This does not establish timer catch-up.

The disposable recovery drill interrupted a real child process after replacing
a fixture file and before recording completion. Reopening SQLite revealed the
applying phase, verified backup, changed target and persistent stop. The
original claim could not be reused. A separate simulated decision covered the
verified restoration. All 116 Python tests passed including concurrent claims,
unknown state preservation and stop before apply. The journal currently covers
only the isolated fixture. Real adapter recovery and disposable-system rollback
validation are still required.

## Persistent timer restart acceptance

Ran `tests/timer_acceptance.py` with the installed worker, real ClamAV and
temporary user units derived from the daily templates. The timer was stopped
across the 2026-12-30 19:39:00 UTC deadline. No scan ran while stopped.
Reactivation triggered a scan at 19:39:02.393446 UTC. It checked one benign
fixture and stored one completed report. Restarting the timer again produced
no duplicate. Temporary units, timer stamp and private state were removed.
The test changes the calendar deadline, jitter, runtime paths and scan scope.
It exercises timer restart inside a running user manager. A manager restart
and seven daily pilot reports remain separate acceptance checks.

## Linux Go supervisor

Built the Linux desktop supervisor with the locally extracted Go 1.27.5 SDK.
The Go tests exercise worker failure, fixed arguments and graceful shutdown.
Installed the binary under the pilot application directory and applied the
desktop unit drop-in. The refreshed service was active with zero automatic
restarts, the tray reported embedding and unauthenticated status returned 401.
The independent daily and watchdog timers stayed active. The Linux worker
continues to provide dashboard, policy and notification logic. Windows service
integration, installers and second-device acceptance remain outstanding.

## Linux bundle acceptance

Built the x86_64 archive and verified the bundled dashboard files matched the
checkout byte for byte. An isolated home with a space in its path passed offline
installation, a second installation of the same build, release rollback and
removal. The installed CLI recorded a stop which persisted across the switch.
The test also verified refusal to remove an unrelated replacement file,
retention of the state database and rejection of a corrupted payload.

The existing live pilot uses unmanaged unit files and was left in place.
This offline test skips user manager activation. Fresh desktop activation,
rollback between distinct releases, service migration, and second-device
acceptance remain open.

## Windows observation preview

Built the amd64 Windows Go worker and per-user Task Scheduler installer archive.
Go adapter tests passed for fixed custom scan arguments, ambiguous outcomes,
failures, timeouts, retry severity and scoped retention. Windows-targeted go vet,
PowerShell syntax parsing and archive checksum verification passed on Linux.
The worker records local version 2 observations. No Windows host, live Defender
scan, interactive task registration, upgrade, rollback or removal was tested.
The scheduled worker is an initial Windows deployment path. Full Windows
service integration, alerts and downstream review remain outstanding.

## Windows report viewer compatibility

The Windows ZIP now includes a portable Python dashboard and local Defender
indexer. An isolated Linux acceptance run loaded only the ZIP's modules plus
the standard library. The real Go encoder with simulated outcomes 0, 2 and 5
produced three immutable reports, three pending reviews and one urgent alert.
Reindexing produced no duplicates. The authenticated API reflected the worker
stop file and kept the private fixture path out of summaries. Go tests, 118
Python tests and 11 Chromium tests passed. Windows runtime, scheduling,
native notifications and real Defender outcomes remain unverified.

## Continuous local Wazuh ingestion

The installed CLI supports incremental local Wazuh 4.x feeds. SQLite commits
the offset, report, deduplication keys, review queue, alert and preservation
hold together. The installed service template validated and remains disabled
because /var/ossec is absent. No manager or agent was provisioned.

124 Python tests passed. A separate installed-worker check verified restart,
append, hold creation and redacted console output against a temporary feed.
Fixture tests include partial writes, rotation, rapid regrowth, input limits,
disk failure rollback and stop handling. The watcher checks the final 256
committed bytes for rewrites. It cannot detect every in-place change or claim
complete delivery across rotation. See the later isolated Wazuh test for
manager and agent results.

## Subscription review acceptance

On 30 December 2026 the signed-in Codex CLI returned a validated review for
one synthetic monthly snapshot in an isolated database. The test first supplied
a missing provider executable and verified the cooldown. It advanced the test
clock six minutes and reopened the queue for one real request. The result
matched the report ID, assessed medium risk, suggested local inspection and
created one monthly alert. The host queue remains disabled. No real laptop
evidence or API key was supplied. This test covers provider recovery after a
simulated failure. Real network interruption and runtime isolation still need
independent verification.

The subsequent expiry fix prevents an expired worker from publishing a result
or setting a new provider cooldown even before another worker reclaims the job.
125 Python tests passed. The live request was not repeated after this fix.

## Missing-device diagnostics

Added an authenticated Linux dashboard form for missing printers, shares and
other devices. It records a local incident and checks link state, IPv4 default
route, resolver configuration, memory pressure and Avahi service state. The
device alias is a local grouping label. No device query occurs. This cannot
confirm DNS resolution, firewall decisions or remote service availability.
The real host probe returned all five observations. Avahi was inactive, which
alone does not establish a fault. No settings were changed by the probe.
126 Python tests and 12 browser tests passed, including access control, stop,
alias privacy and opening the resulting timeline.

## Dashboard APT previews

The Linux inventory view now simulates a selected cached APT offer. The
authenticated endpoint rejects concurrent previews, unlisted packages, stale
versions and emergency stop. It logs the simulation without granting approval.
127 Python tests and 13 browser tests passed. A temporary inventory on the
pilot machine confirmed dictionaries-common 1.31.4 to 1.31.5 in simulation.
No packages were installed. The scheduled pilot still has 0 of 7 days recorded.

## Defender signature age

Added a bounded Windows PowerShell status query before each Defender scan.
The dashboard flags definitions older than 48 hours at scan start. Missing
timestamps preserve the previous unknown-age report format. Go tests, 127
Python tests, 14 browser tests and the rebuilt Windows ZIP fixture acceptance
test passed on Linux. Live Defender status and scans still need Windows validation.

## Interactive Windows viewer alerts

The Windows ZIP now includes an isolated Tk popup for urgent Defender
reports while the viewer runs. It receives display text over stdin. The
viewer retains the session token, validates the returned action and uses
the durable alert queue. Report import continues while the popup is open.

The ZIP acceptance test exercised invalid responses, snoozing and opening
the matching report with a mocked browser. Running
`xvfb-run -a .venv/bin/python tests/windows_popup_acceptance.py` exercised
the three packaged buttons and closing the window on Linux. Windows desktop
testing remains outstanding.

## Interrupted restoration

The isolated recovery drill now kills a second worker after it restores
the temporary file and before it records completion. Restoration consent
is bound to the original request. Both journal entries change together on
claim and reconciliation. A missing write, unrelated edit or corrupt backup
leaves the pair awaiting review without replaying the write. The CLI drill
and 130 Python tests passed. This exercise does not verify package rollback.

## Disposable package rollback

The package-drill command exercised real dpkg in Bubblewrap with a private
root and two generated package versions. Upgrade and downgrade both passed
post-interruption verification. An initial standalone temporary-root probe
encountered host needrestart hooks. Their writes were denied. The shipped
drill excludes host configuration and fails closed without Bubblewrap.
The host database had no koios-drill entry after testing. 133 Python tests
and the rebuilt Linux offline bundle acceptance checks passed. Live updates
remain disabled.

## Unconfigured package recovery

The Debian drill now stops at the unpack/configure boundary in both
directions. The restored payload can match version 1 while the package
is still unpacked. That case stayed under review until a separate decision
and verified installation. All three sandbox scenarios and 135 Python
tests passed. No live package or running dpkg process was interrupted.

## Live Debian configuration checks

Inventory now records dpkg configuration gaps independently of APT listing
coverage. CLI and dashboard APT simulations repeat this check. The live
read-only probe found no incomplete records, and the dictionaries-common
simulation remained non-executable. 138 Python and 14 browser tests passed.

## ClamAV definition review

The inventory and scanner now share definition age parsing. The Linux
dashboard shows the version and age at collection. The definition-preview
command binds a review to the local version and age category. A changed
version invalidated a test request. 140 Python and 14 browser tests passed.
The pilot's local database version 28226 was within 48 hours. Remote
candidate availability and live refresh remain unverified.

## Daily pilot dashboard

Linux now serves the rolling seven-day pilot through authenticated job
status. The dashboard links attempts to local reports and distinguishes
missing days, partial coverage and unknown resource measurements. 140 Python
tests and 15 browser tests passed, including the mobile pilot view. The live
pilot remains at zero observed days before its first scheduled run.

## User service failure diagnostics

Recognized systemd results now inform grouping, popup explanations and
local incident details. A transient test service running /usr/bin/false
reported exit-code and status 1 as expected. Its failure state was reset.
143 Python and 16 browser tests passed. OOM and signal outcomes used fixtures.

## Incident diagnostic retries

The Linux dashboard now records read-only rechecks in the original incident
timeline, highlights changes and rechecks the current user service state
where applicable. Emergency stop, concurrent requests, grouping expiry,
privacy and immutable reports are covered. 145 Python and 16 browser tests
passed. Application-level recovery verification is still pending.

## Local printing evidence

Printing discovery and retries now compare CUPS queue acceptance. The
pilot scheduler returned no configured destinations. Tests simulated a
queue changing from rejecting to accepting jobs. Physical printer status
and job completion are unverified. 148 Python and 17 browser tests passed.

## Event-driven Linux integrity checks

The optional baseline watcher now registers inotify watches while traversing
approved scopes. Notifications trigger fresh snapshots and periodic fallback
continues. Nested replacement, new directory coverage, unavailable watches and
state-directory overlap are tested. 151 Python tests passed. The installed
CLI reported a modified disposable file in 0.26 seconds with a 60-second
interval. No persistent baseline was accepted or watcher enabled.

## File integrity desktop alerts

New differences and file coverage gaps now queue an integrity alert.
The report, review, alert and comparison state commit together. Concurrent
checks of identical evidence queued one alert. A failed alert insertion
rolled back the observation so a later check could retry. 153 Python and
17 browser tests passed. Persistent monitoring still requires owner selection
and acceptance of a baseline.

## Integrity watcher progress

Added persistent progress per watcher, local dashboard status and independent
watchdog alerts for errors and overdue checks. The installed CLI advanced
progress while an isolated fixture stayed unchanged, kept one report and
recorded a clean SIGTERM exit. Tests simulated overdue intervals, deduplication
and emergency stop. 154 Python and 17 browser tests passed. No persistent
watcher was started.

## Isolated Codex outage recovery

The Linux subscription adapter now requires Bubblewrap and binds the file
login read-only. The standalone isolation check verified a private network
namespace offline, shared networking online, a read-only synthetic login
and exclusion of the fixture database, desktop bus and user configuration.
The real signed-in CLI timed out offline. After advancing the isolated
queue clock, the online retry returned a validated synthetic monthly review
with unknown risk, local inspection suggested and one alert. The installed
adapter passed the isolation check. 155 Python tests passed. Live report
review remains disabled. Token renewal inside the sandbox is unverified.

## Complete review queue visibility

Replaced the dashboard's latest-100 review count with totals across retained
reports. Status filters and numbered pages include report type, time and
local evidence links. Verified 105 reports with identical timestamps,
authentication and malformed query rejection. 157 Python and 18 browser tests
passed. The rebuilt Windows archive passed the Linux fixture acceptance test.

## Quarantine review

The Linux CLI can now recheck one numbered ClamAV finding in Downloads.
Approval repeats the byte scan and identity comparison. A harmless private
ClamAV signature verified the real scanner path. Tests rejected changed
content, same-content replacement, swapped directories, symlinks, hard links
and unconfirmed signatures. 162 Python tests passed, including five quarantine
tests also run against the installed CLI environment. Quarantine execution
and restoration remain outstanding.

## Single-file vault

Added opt-in Linux quarantine and restore with a seven-day gate, independent
decisions, fresh file checks, single-use claims and a persistent move journal.
Disposable tests used simulated pilot and detection evidence with real
filesystem moves. They covered restoration after approval-history pruning,
conflicting paths, changed files, pause, cancellation and interruption after
rename. 169 Python tests passed. Live vault access remains disabled.

The 31 December scheduled scan checked 940 of 1,045 discovered files, with
131 gaps and zero findings. It counted as the first usable pilot day despite
incomplete coverage.

## Quarantine crash boundaries

The Linux worker now restricts permissions and syncs the file before rename.
Two child processes exited immediately before and immediately after rename.
The disposable file was owner-read-only in each case. Reconciliation recorded
the original path for review or verified quarantine without replay. 170 Python
tests and Linux bundle lifecycle checks passed.

## Automatic vault reconciliation

The independent Linux watchdog now inspects interrupted file moves. The
claim and filesystem transactions share a process lock. Tests confirmed an
active claim was skipped, an uncertain result alerted once across two passes
and an interrupted restoration was verified without replay. File paths were
absent from the notification and redacted summary. 172 Python and 19 browser
tests passed. The live vault remains disabled.

### Scan coverage review

The local dashboard now filters skipped entries by reason and path, preserving
the original evidence in pages of 25. All 20 browser tests passed. The installed
dashboard rendered the saved scheduled report in a local browser with 105 scanner
limits, 22 access denials and four exclusions. This improves review only. The
scan remains incomplete.

### Local firewall evidence

Installed the bounded UFW journal check for literal peers and retries.
The live journal returned zero matches for a documentation address.
Synthetic records verified outbound filtering and IPv6 normalization.
175 Python and 20 browser tests passed. Application attribution and
privileged firewall changes remain unimplemented.

### Static hostname checks

Device diagnostics and retries now compare hostname aliases with local
hosts entries and count UFW blocks for matching addresses. Missing entries
combined with absent nameserver configuration produce a diagnostic hint.
The installed check found two localhost addresses. No network lookup was
performed. 178 Python and 20 browser tests passed.

### Dashboard definition review

Installed an authenticated review of the selected inventory's ClamAV version,
current urgency, FreshClam service state and policy holds. A live inventory
in a disposable store verified the installed definitions were within 48 hours.
The updater service was inactive and disabled. No update was performed.
179 Python and 21 browser tests passed.

### Scheduled definitions and interrupted rollback

Correction to the daemon-only check above. The system FreshClam one-shot
timer is active and enabled, and its last job succeeded. The dashboard
now shows these separately. Installed the offline definition drill and
verified both worker interruptions using three real database files copied
to temporary storage. The marker was clean, detected and clean again.
System database replacement and fresh authentication remain untested.
182 Python and 21 browser tests passed.

### Packaged installer lifecycle

Rebuilt both archives and compared the shipped dashboard assets byte for
byte with the checkout. Verified the Linux recovery drill module in the
wheel. Linux offline lifecycle and Windows ZIP viewer checks passed.
The Windows installer now verifies its rollback copy and removes an empty
managed directory so a clean reinstall works. The packaged script passed
PowerShell tests on Linux using simulated Windows identity and task commands,
including registration failure, active-task protection, corrupted payload
and backup, rollback, reinstall and preservation of unrelated files.
Run `pwsh -NoProfile -File tests/windows_installer_acceptance.ps1` after
building the ZIP. Native Windows testing remains outstanding.

### Windows worker process tests

Added a manual Windows CI workflow and a process test using a disposable
profile, paths with spaces and a stand-in Defender executable. The Linux
host build passed retry, stop during scan, persistent pause, resume and
duplicate ingestion checks. Go tests, Windows fixture cross-compilation,
ZIP viewer and isolated Tk popup tests passed. Workflow YAML and paths
were checked locally. No workflow was pushed or dispatched. The Windows
executable, real Defender and Windows task registration still need native tests.

### Windows worker exclusion and stop controls

Added a process lock to prevent overlapping workers and a quick resume
from clearing an unobserved stop. Added authenticated dashboard controls
with explicit resume confirmation. Go tests, 183 Python tests and 22
browser tests passed. Rebuilt the ZIP and verified its dashboard against
the Linux host build of the worker, including stop across launches,
resume, active scan cancellation and duplicate import. The PowerShell
simulation passed. The Windows-specific exclusive handle and dashboard
sharing violation check await the native workflow.

### Linux stop and resume during scans

Manual, daily and weekly scans now retain the stop or maintenance request
for their current run across a rapid resume. The ClamAV version check uses
the interruptible scanner process handler. A stalled version probe exited
without retry after stop and resume. A weekly fixture deferred its retry
and a later run succeeded. Real ClamAV scanned one harmless file in a
temporary state directory. All 185 Python tests and Linux offline bundle
acceptance passed. Installed the changes and verified control persistence
in a separate temporary store. The pilot stop setting was left unchanged.

### Linux dashboard stop and maintenance

The authenticated dashboard uses the same controls as the tray. Releasing
a pause checks its identifier inside the write transaction so stale tabs
cannot clear a newer stop. Tests verified cancellation of approvals, independent
maintenance state and dismissal of the confirmation dialog. All 186 Python
and 23 browser tests passed. Rebuilt both packages and passed Linux offline
installation, ZIP viewer and host-built worker acceptance. Installed locally
and confirmed unauthenticated control requests return 401.

### Offline device dashboard

Added optional status export and import with manual aliases, timestamps,
pause flags, antivirus status and review counts. Imported files are
unverified observations with no control or approval capability. Tested
exchange between isolated stores, rejection of extra fields and stale
updates, browser download, import, persistence and removal. 189 Python
and 24 browser tests passed. Both archives rebuilt. The Windows ZIP viewer
exported fixture status on Linux and Linux offline acceptance passed.
Installed the dashboard locally. Physical second-device validation remains.

### Local questions and action previews

Installed Ask Koios with rule-based browser answers, follow-up questions,
report links and the existing policy-checked APT and ClamAV previews.
No free-form model or shell execution is involved. Browser tests verified
coverage explanations, package follow-ups, preview failure handling and
rejection of command-like text. All 26 browser tests, Linux offline
lifecycle and the Windows ZIP viewer checks passed. Both local archives
were rebuilt. Verified the installed dashboard serves the new script.

### Incident outcome history

Installed owner-reported outcomes and local suggestions for matching Linux
incidents. Corrections replace a single observation without rewriting the
diagnostic report. Tests covered successful and failed steps, retention,
matching boundaries, dashboard edits and absence of action requests.
191 Python and 28 browser tests passed. Rebuilt both archives and passed
Linux offline lifecycle and Windows ZIP viewer checks. The installed
dashboard rejected an unauthenticated outcome submission.

### Owner-enabled local name resolution

Added a named policy for one Avahi hostname after the pilot. A matching
discovery incident can invoke a bounded IPv4 lookup and retry once.
Simulated resolver tests covered the pilot gate, exact target, pause and
revocation during retry, wrong responses, interruption and deduplication.
197 Python and 28 browser tests passed. Rebuilt both bundles and verified
the Linux lifecycle and Windows ZIP viewer. The installed policy is off.
The pilot has one usable day. No live lookup was requested or tested,
and application-level recovery remains unverified.

### Open requests and revocation

Linux now lists pending requests and unused vault approvals in the activity
log and CLI. Owners can deny or revoke one exact request. The watchdog
audits expiration. A concurrent test verified that worker claim and
revocation are mutually exclusive. 201 Python and 29 browser tests passed,
as did Linux offline lifecycle and Windows ZIP viewer checks. Both archives
were rebuilt. The installed dashboard rejected unauthenticated access to
the open list and decline endpoint. The dashboard grants no execution authority.

### Pilot finding assessments

Installed local per-finding assessments with stale edit protection, audit
entries and daily pilot totals. Tests verified that corrections preserve
scanner evidence, alert states and approval boundaries. Labels expire
with their report and stay outside redacted summaries. 202 Python and
30 browser tests passed, along with Linux lifecycle and Windows ZIP viewer
checks. Both archives rebuilt. The live pilot has one usable day and no
detections. The dashboard rejected an unauthenticated write.

### Recorded recovery drills

Ran the new pilot-drill command with real disposable file, dpkg and
ClamAV fixtures. All three passed. The installed pilot view reads the
summary separately from daily coverage. Tests covered interrupted work,
stop between drills, incomplete verification and privacy. 206 Python tests
passed. The first browser run timed out on weekly schedule rendering.
All 31 browser tests passed on a separate rerun. Rebuilt both archives
and passed Linux offline lifecycle and Windows ZIP viewer acceptance.

### Missed daily scan verification

The replacement manager started the fixture scan in 0.26 seconds. One file
was checked and the next restart produced no duplicate. All 207 Python and
32 browser tests passed, along with Linux bundle and Windows ZIP fixture
checks on Linux. Native Windows validation remains open.

### Stop active Codex reviews

Disabling cloud review, emergency stop and maintenance now invalidate the
current claim in the same transaction as the control change. The worker
checks before transmitting input and during execution. A cancelled report
stays queued, with no provider cooldown. Stopping cannot recall sent data.

All 209 Python tests and the Linux bundle lifecycle passed. After installing
the wheel, all 17 review tests and the Bubblewrap isolation check passed.
Cancellation used a local test process. Cloud review stayed disabled on the
pilot. The live outage check above predates this worker change.

### Short-lived service failures

The existing failed-services worker now checks recent systemd user journal
failure metadata after polling active failures. An older fixture invocation
from the real journal was replayed into a temporary store by widening the
time window and filtering to that unit. The first pass recorded one exit
failure and the second recorded none. The installed command with its normal
ten-minute window returned zero reports and zero unverified rows in isolated
state. All 211 Python tests and the Linux bundle lifecycle check passed.
This covers systemd user services, not arbitrary application crashes.

### Foreground application exit diagnostics

The Linux watch-app command observes the direct child and records an
unexpected exit through the incident, notification and review queues.
The installed wheel detected SIGABRT from a disposable process with core
dumps disabled, returned 134 and produced no dump. The fixture used private
temporary state. All 214 Python tests and Linux bundle checks passed.
Detached applications and programs started outside the wrapper remain
outside this check. This host has no systemd crash collector.

### Application network failures

Added explicit connection and timeout code mappings to watch-app. The
first timeout is quiet. A second consecutive timeout for the same label
and dependency within ten minutes starts local diagnostics. The loopback
test in tests/application_network_acceptance.py passed against the checkout
and installed wheel using curl under two labels, two real timeouts and
one refused connection. Two reports shared one incident and one alert.
This leaves native printing and file-sharing client validation open.
All 217 Python tests and Linux bundle lifecycle checks passed.

### Native discovery failure checks

The checkout and installed Linux wheel passed the isolated CUPS lpstat
and Samba smbclient test. Both clients failed against the same missing
name, producing two diagnostic reports and one alert. No print jobs,
mounts or recovery operations ran. The watched client exit code mapping
is explicit. A generic failure code cannot prove the cause.
All 218 Python tests, loopback checks and Linux bundle checks passed.
One approved lookup across printing and file sharing was verified with a
simulated resolver. Physical device recovery remains unverified.

### Native Avahi recovery

The checkout and installed wheel passed tests/avahi_recovery_acceptance.py.
An isolated native daemon became available between attempts. The second
lookup returned the expected address, which was absent from the SQLite
files. Two related observations produced one alert and a diagnostic recheck
did not repeat the lookup. The test simulated pilot eligibility only in a
temporary store. All 13 discovery and watched application unit tests passed.
Host discovery remains disabled. Real printing and share access after
recovery still need verification.

### Blocked destinations in incident details

The Linux dashboard groups recent matching outbound UFW blocks by peer,
protocol and destination port. The reporting app is shown separately
because this log cannot confirm which app sent the traffic. No privileged
access change is offered. Synthetic journal fixtures verified port parsing,
ambiguous fields and redaction. All 220 Python tests, 33 browser tests and
the Linux bundle lifecycle passed. The installed wheel passed all eight
firewall evidence tests and the desktop served the rebuilt dashboard.

### Permission denial diagnostics

The installed watch-app command recorded a real denied launch in temporary
state without retaining the program path or arguments. Application-defined
permission codes are separate from launch denials. Synthetic kernel records
tested AppArmor process and timestamp matching. A live AppArmor denial
remains unverified. All 223 Python and 33 browser tests passed, along with
Linux bundle lifecycle checks, nine installed application tests and the
native CUPS and Samba failure fixture.

### APT recovery evidence

The installed preview accepted the empty dependency marker in the real
acl simulation and matched cached prior archives for acl and libacl1.
The decision fingerprint covers their metadata and SHA-256 digests.
The preview remained administrative and non-executable. No APT changes
were made. Archive authenticity and real system rollback remain unverified.
All 226 Python tests, 33 browser tests and Linux bundle checks passed.

### Verify reviewed package versions

The update-verify CLI compares each package in an approved simulation with
one dpkg snapshot. A private dpkg root verified prior, unpacked, configured
and rolled back states using real package operations. With temporary review
state, the installed CLI correctly returned 1 for the unchanged acl and
libacl1 versions and recorded both results. No host packages changed.
All 228 Python tests and the Linux bundle lifecycle passed. Version checks
do not verify application health or authorize installation.

### Dashboard package verification

The Linux activity log lists approved APT simulations in pages of ten and
checks the selected fingerprint against the stored decision before verifying
versions. The result shows package configuration gaps and reboot evidence.
All 229 Python tests, 34 browser tests and Linux bundle checks passed. The
installed dashboard API passed its authentication, pause, stale fingerprint
and read-only verification test. The browser test used a partial-match fixture.

### Queue reviewed updates from the dashboard

The inventory and Ask Koios previews can now queue an APT or ClamAV
review request. The server rechecks the plan fingerprint and rejects
duplicates and intervening pauses. All 230 Python tests and 34 browser
tests passed. Installation remains disabled.

### Daily software review overview

The Linux dashboard links directly to the last inventory and shows gaps,
stale definitions, package configuration issues and cached offers. New
inventories compare offers with the prior successful APT reading. The
installed dashboard loaded the existing 227-offer inventory. The first
comparison will appear after the next successful collection. All 231
Python and 35 browser tests passed, along with the Linux bundle lifecycle
and Windows ZIP fixture checks on Linux. Native Windows remains unverified.

### Weekly idle APT simulations

The opt-in jobs worker now checks all non-manager sessions for ten idle
minutes and defers on missing evidence, load, memory pressure or owner
controls. Live probes deferred on active desktop and high load. With idle
and resource checks simulated as eligible in temporary state, real APT
metadata produced an acl plan for review and zero approval requests.
No schedule was enabled on the host. Automatic installation remains open.
236 Python and 35 browser tests passed. After adjusting combined job exit
codes, 22 scheduler tests and Linux bundle checks passed. The installed
wheel passed all five planning tests.

### Weekly plans in the review queue

The latest weekly plan now appears in the activity log with per-package
previews. Queueing repeats the APT simulation and checks the schedule,
owner controls and fingerprint before creating a pending request.
Reconfiguration retires the previous plan. No request grants installation
authority. The full suite passed 237 Python and 36 browser tests. One
additional dashboard API test passed separately. Linux bundle and Windows
ZIP fixture checks passed. The installed desktop passed seven targeted
checks after the dashboard and maintenance files were updated individually
during an active daily scan.

### Live daily service status

The default Linux pilot now distinguishes a running daily service from
missing reports. The installed CLI displayed the 1 January run with CPU
and memory readings while the usable count remained one. The desktop was
updated individually during that run and the scanner retained its PID.
The full suite passed 240 Python and 37 browser tests. Alternate state
directories omit live service readings.

### One-shot Linux authentication exercise

The CLI and offline Linux bundle include a non-executing polkit check for
a current approved APT simulation. A private polkitd loaded the shipped
policy and denied both non-session checks. The desktop has no registered
Koios policy. No host password prompt or privileged change occurred.
Mocked interactions covered repeated checks, cancellation, cached grants,
timeout and changed plans. All 244 Python tests and Linux lifecycle checks
passed. The installed CLI passed the isolated denial fixture. Live password
prompts and a trusted privileged executor remain unverified.

### Interruptible authentication checks

The non-executing authentication exercise now watches for owner controls
during terminal confirmation and polkit interaction. A helper requests
cancellation on its original D-Bus connection when its parent closes the
pipe or the deadline expires. A private test authority confirmed both
cancellation IDs, and a real private polkitd denied a non-session request.
The installed helper passed the isolated denial check. All 245 Python
tests and Linux bundle lifecycle checks passed. Actual desktop prompt
closure and successful interactive authentication remain unverified.

### Daily scan contention

The second pilot day checked 1,000 of 1,104 discovered files and recorded
129 coverage gaps and zero findings. The installed daily service now
retries scanner lock conflicts after 15 minutes. All 246 Python tests and
the offline Linux bundle checks passed. A transient systemd oneshot with
a two-second delay started twice after a simulated exit 75 and succeeded
on its second start. The CLI lock test covered both pause controls.

### Pilot coverage breakdown

Both installed daily reports reconcile with the new fixed-label gap counts.
Day two had 103 file size limits, one time limit, 23 access denials and
two excluded special files. Scan limits and permissions are unchanged.
All 246 Python tests, 38 Chromium tests and Linux bundle checks passed.

### ClamAV definition verification

The installed CLI compared the live database with an isolated review
and returned 1 for the unchanged serial. No refresh ran. Tests cover
advanced and regressed serials, stale and future timestamps, approvals,
maintenance and dashboard rendering. All 247 Python tests, 39 browser
tests and Linux bundle checks passed.

### Watchdog during scheduled retries

A temporary user service exited 75 and entered a three-second retry
delay. The installed code previously classified the delay as running.
The new probe reported retry_pending during the delay and running after
restart. Unit tests cover a simulated 15-minute wait and gaps in sampling.
All 249 Python tests and Linux bundle lifecycle checks passed.

### Local Snap change history

A disposable inventory on the pilot device found 33 installed Snaps and
one completed automatic refresh. Redacted output omitted the change rows.
Fixtures covered a failed refresh, a pending one and malformed history.
All 250 Python tests, 39 Chromium tests and Linux bundle checks passed.
No store query or refresh ran. Available Snap updates remain unknown.

### Optional Snap offer checks

The installed Snap client queried a private fixture socket in a network
namespace without external connectivity. Both an empty response and a
new revision produced the expected inventory results. The fixture observed
only GET requests to /v2/find?select=refresh. No live store check ran.
The pilot setting remains off. All 251 Python tests, 39 Chromium tests
and Linux bundle checks passed.

### Installed versions after update offers

A disposable inventory compared 3,408 installed APT packages with the
last local snapshot. All 227 previously offered packages retained their
prior versions. Tests cover offline Snap revision changes and unavailable
or ambiguous package records. No online checks or updates ran.
All 253 Python tests, 39 Chromium tests and Linux bundle checks passed.

### Wazuh feed rotation

The installed CLI followed a disposable Wazuh 4.x fixture at one-second
intervals. It preserved three distinct Rootcheck alerts, including one
appended before unlink and one on the replacement. The replacement report
marked rotation as incomplete. All 255 Python tests and Linux bundle checks
passed. That rotation test used generated records.

### Isolated Wazuh manager and agent

The Wazuh 4.14.12-1 amd64 agent and manager packages matched the SHA-256
values in the signed repository index. A disposable KVM guest isolated the
agent in a separate filesystem root and used a fresh agent key on loopback.
The real manager emitted rules 501, 510 and 550 for the agent connection,
a harmless Rootcheck marker and a real-time file edit. Koios verified the
hold and urgent alert, before and after hashes, redaction, checkpoint
recovery and duplicate suppression. ClamAV checked the edited file in a
network-disabled namespace with no gaps or detections.

The guest used serial output in two batches. It had no Wazuh indexer,
so indexer and keystore warnings were expected. No host agent, external
endpoint, continuous remote forwarding or 5.x compatibility was tested.
Run the [manager test](GUIDE.md#isolated-wazuh-manager-test) to reproduce.

### Wazuh forwarding between separate guests

The installed Koios package passed both the single-guest and two-guest
acceptance tests. In paired mode the Wazuh 4.14.12 agent and manager ran
in separate KVM guests connected by a private virtual Ethernet link.
Koios verified the agent address, received the Rootcheck event before the
file change in a separate batch, and checked every committed byte offset.
Rules 501, 510 and 550 arrived in both modes. Evidence retention, urgent
alerting, hash checks, replay suppression and the offline antivirus scan
passed. All 17 Wazuh unit tests passed.

The manager forwarded JSON through its serial console during the short
test. Sustained forwarding, outage recovery, Wazuh 5.x support and a
physical second laptop remain unverified.

### Wazuh recovery after a short network outage

The two-guest test disabled the agent interface before editing the watched
file. Wazuh logged two failed connections during the interruption. The
manager received the queued event about nine seconds after link restoration.
The guest then observed an established connection to the manager and made
a second edit. Koios received both rule 550 events exactly once in the
observed stream and verified the complete sequence of file hashes.

The outage, paired and single-guest runs all passed, including offline
ClamAV scanning. All 17 Wazuh unit tests passed. This test kept both
guests running. Recovery across an agent restart and prolonged outages
remains unverified.

### Weekly scan resource and power tests

A temporary systemd job ran on physical AC using the installed worker,
20% CPU quota and a 3 GiB memory limit. It checked all 2,342 regular files
in the system zoneinfo, common licenses and hicolor icon directories.
It reported incomplete coverage for 414 excluded symlinks, zero errors and
zero findings. The job took 5 minutes 11 seconds and peaked at 1,000 MiB.
Another activation returned not_due. The previous 1 GiB weekly limit left
little headroom, and both daily pilot peaks exceeded it.

The revised worker streams file-list writes. All 256 Python tests and Linux
bundle checks passed. A fresh wheel install passed the real ClamAV cancellation
test using an isolated battery reading followed by physical AC. The desktop
installation was updated. The optional weekly scheduler remains unconfigured.
Physical unplugging and a whole-root scan remain unverified.

### Private state aliases during root scans

Before the fix, a disposable root scan’s inventory included a private marker
through a bind mount. The packaged build now excludes direct, nested and
parent aliases. ClamAV checked five public paths with zero findings and
no scanner errors. The worker retained the exclusion gaps and declined a
second run. This covered a complete disposable filesystem, not the owner’s
full disk. Hard links and copies remain outside this mount check.

All 257 Python tests, Linux bundle checks and packaged weekly power tests
passed. The installed application was updated without enabling weekly jobs.

### Vault mount checks

The installed package refused moves across three same-device bind mounts
covering the source directory, the file itself and the state directory.
The test used synthetic evidence in a temporary store. It verified both
revalidation and the move boundary, including unchanged content, original
permissions and an empty destination. Run
`.venv/bin/python tests/vault_mount_acceptance.py` with Bubblewrap.
All 259 Python tests and Linux bundle checks passed.

### Separate ClamAV authentication checks

An isolated polkit daemon loaded both packaged actions and denied
non-session checks. A private authority verified timeout, stop and
denial for each action. The installed CLI adapter used the local
ClamAV version and recorded cancellation in a disposable review.
All 261 Python tests and Linux bundle checks passed. No system policy
was registered. These checks cannot install software or definitions.

### Interactive Linux authentication in KVM

The diskless guest passed five real pkttyagent and PAM challenges. A wrong
password was denied, two consecutive APT checks and one ClamAV check each
required fresh authentication, and an unanswered prompt timed out. The
test verified each helper exit status. Both private authority tests and
all 261 Python tests passed. The guest supplies a rule for its test account.
Stock desktop session behavior remains unverified.

### Flatpak review and offline verification

A temporary file-only Flatpak repository supplied three runtime commits.
Publishing the third commit invalidated a pending review of the second.
A fresh review passed. Offline checks distinguished the original installation
from the exact reviewed commit after the test updated its disposable runtime.
The review path has no installation authority. Dependencies, permission
changes, trust and rollback still require separate evaluation.

### Offline Flatpak recovery drill

A temporary runtime was upgraded and restored with Flatpak 1.18.6 and
OSTree 2026.7. Both workers exited before recording completion. The journal
recorded separate decisions and the deployed file and commit were checked
after each exit. Recovery succeeded with the original repository unavailable
and the old commit absent from the installation cache. The negative checks
rejected a damaged snapshot and deployment drift. Live rollback remains
disabled.

### Windows viewer and worker rollback

The Windows ZIP includes a checksum manifest for the dashboard, PowerShell
scan controls and bundled viewer files. Linux PowerShell tests simulated
the Windows identity, task scheduler and shortcuts. Corrupt incoming and
backup viewer files were rejected. A failed shortcut save preserved both
release pairs. Rollback restored both components. Native Windows testing
is still outstanding. The Linux bundle passed the isolated installer
lifecycle and both rebuilt archives matched the shared dashboard assets.

### Windows installation verification

The ZIP now includes a read-only installation check. Linux PowerShell
simulation covered daily and weekly tasks, an unexpected interval or day,
a changed shortcut and an extra viewer file. The packaged dashboard served
its web assets, denied an unauthenticated status request and accepted the
private session. The packaged viewer import and host-built worker tests
passed. The real Windows Task Scheduler, shortcut launch and Defender scan
still require Windows acceptance.

### Separate scheduled and manual scan evidence

The live systemd test reproduced a manual start carrying an earlier
timer trigger while the timer remained active. The scheduled unit now
refuses direct starts. The dashboard uses a separate manual unit with
the same scan scope, resource limits and shared scan lock. New daily
entries require a matching timer trigger and service cgroup. Earlier
service reports remain visible with their original eligibility.

A disposable timer and its retry both supplied scheduled evidence.
Manual activations with the timer active and stopped were both excluded.
The Linux bundle upgraded and rolled back across the unit layout change.
All 271 Python tests and eight targeted browser checks passed.
