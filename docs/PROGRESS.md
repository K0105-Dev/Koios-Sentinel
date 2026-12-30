# Implementation and rollout evidence

Source: the owner's Koios Sentinel implementation plan, dated 29 December 2026. The PDF is a design reference, not evidence that any rollout or approval has occurred.

## Implemented: Linux scan foundation

- Python CLI and installable console entry point.
- Read-only ClamAV scanning with explicit scope, signature age, detections, skipped paths and errors.
- Separate completed/incomplete/failed coverage states; unknown or stale signatures raise warnings.
- SQLite report history, pending review records, count-only redacted exports, 30-day pruning.
- One retry for failed scans, process locking, persistent emergency stop for subsequent scans.
- Daily user systemd service/timer templates with persistent catch-up, resource limits and private output handling.

## Validation on 29 December 2026 (local time)

- Twenty Python tests and two Chromium browser tests passed, including timeout findings, privacy, stop/retry and retention behavior.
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
- No mutation endpoints or external page requests. Scanner text renders as text, not HTML.
- Browser tests verify navigation, report evidence, offline requests, token handling and mobile layout. API tests verify authorization, cross-site rejection and traversal rejection.

## Required observation evidence (not yet completed)

- [ ] Install and enable the user timer with the intended scan scope.
- [ ] Collect seven genuine daily reports and review coverage/resource use.
- [ ] Verify a missed activation catches up after a real manager restart.
- [ ] Verify notifications for findings and repeated scan failures.
- [ ] Validate weekly AC-only broad scans and eligible-job deferral.

## Remaining implementation

1. Extend the policy/audit foundation with adapter-verified facts, atomic single-use execution grants and crash reconciliation. No privileged executor until fresh OS authentication and interruption handling are validated.
2. Rootkit/file-integrity adapter and trusted-environment review guidance; test manager integration for Wazuh.
3. Extend the local dashboard with tray/interactive alerts, owner-configured cloud review, retry/backoff and validated response schema. Offline history and pending queue views are implemented; no reports have been uploaded.
4. Read-only inventory, health and diagnostics; incident grouping across apps; monthly baseline comparison and missing-evidence reporting.
5. Preview/recovery workflow, maintenance mode, durable interrupted-action handling, watchdog; named routine operations remain disabled until explicit owner enablement after the pilot.
6. Update adapters and approval-aware application, fresh polkit authentication, rollback tests on a disposable system.
7. Go service, Windows Defender adapter/installers, second-device installation/offline/removal/rollback tests, optional minimal central status view.

Do not mark the project finished based solely on unit tests. The seven-day observation, interactive OS authentication, external test-manager integration and second-laptop rollout require actual evidence. Keep observation mode enabled until the owner chooses specific routine actions.
