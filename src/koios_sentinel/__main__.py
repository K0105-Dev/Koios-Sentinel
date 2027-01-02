"""Koios Sentinel command-line interface."""
import argparse
import fcntl
from importlib.metadata import PackageNotFoundError, version
import json
import os
import signal
import sqlite3
from pathlib import Path
import sys
import time

from .alerts import Alerts
from .integrity import Integrity
from .jobs import Jobs
from .pilot import annotate, daily_context, pilot_status
from .policy import Action, Policy
from .review import ReviewError, ReviewQueue
from .scanner import scan
from .store import Store, redacted
from .wazuh import Wazuh
from .system_snapshot import SystemReview


def positive(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError('must be greater than zero')
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(prog='koios-sentinel', description='Local observation and security reports')
    try:
        app_version = version('koios-sentinel')
    except PackageNotFoundError:
        app_version = '0.1.0'
    parser.add_argument('--version', action='version', version=f'Koios Sentinel {app_version}')
    parser.add_argument('--state-dir', type=Path, help='private state directory')
    commands = parser.add_subparsers(dest='command', required=True)
    scanning = commands.add_parser('scan', help='scan files or folders without changing them')
    scanning.add_argument('folders', nargs='+')
    scanning.add_argument('--scanner', default='clamscan')
    scanning.add_argument('--timeout', type=positive, default=3600)
    scanning.add_argument('--retry', action='store_true', help='retry a failed scan once')
    history = commands.add_parser('history', help='list local reports')
    history.add_argument('--limit', type=positive, default=20)
    report = commands.add_parser('report', help='show a stored report')
    report.add_argument('id')
    report.add_argument('--redacted', action='store_true')
    from .incidents import Incidents, KINDS
    watch_app = commands.add_parser('watch-app', help='diagnose an unsuccessful foreground application exit')
    watch_app.add_argument('--allow-discovery-refresh', action='store_true',
                           help='allow an already approved hostname lookup on discovery failure')
    watch_app.add_argument('--discovery-code', type=positive, action='append', default=[],
                           help='exit code for failed device discovery (requires --dependency)')
    watch_app.add_argument('--permission-code', type=positive, action='append', default=[],
                           help='exit code for an access denial (repeatable)')
    watch_app.add_argument('--connection-code', type=positive, action='append', default=[],
                           help='exit code for connection failure (repeatable)')
    watch_app.add_argument('--timeout-code', type=positive, action='append', default=[],
                           help='exit code for timeout (repeatable, diagnose after two)')
    watch_app.add_argument('--dependency', help='shared device or service label for network failures')
    watch_app.add_argument('alias', help='local application label')
    watch_app.add_argument('program', nargs=argparse.REMAINDER, help='executable followed by its arguments')
    incident = commands.add_parser('diagnose', help='record a local failure and check for related incidents')
    incident.add_argument('application')
    incident.add_argument('symptom', choices=KINDS)
    incident.add_argument('--dependency', help='local alias for a shared device or service')
    discovery = commands.add_parser('discovery-refresh', help='manage one owner-approved Avahi hostname lookup')
    modes = discovery.add_subparsers(dest='refresh_mode', required=True)
    modes.add_parser('preview').add_argument('host')
    enable_refresh = modes.add_parser('enable')
    enable_refresh.add_argument('host')
    enable_refresh.add_argument('--allow-local-network-query', action='store_true', required=True)
    modes.add_parser('disable')
    modes.add_parser('status')
    commands.add_parser('failed-services', help='observe failed user services once')
    commands.add_parser('health', help='sample device sensors and application resources')
    flatpak_checks = commands.add_parser('flatpak-checks', help='allow Flatpak remote checks during inventory')
    flatpak_checks.add_argument('mode', choices=('on', 'off', 'status'))
    snap_checks = commands.add_parser('snap-checks', help='allow Snap Store offer checks during inventory')
    snap_checks.add_argument('mode', choices=('on', 'off', 'status'))
    commands.add_parser('inventory', help='record installed packages and cached update offers')
    commands.add_parser('watchdog', help='check scheduled workers for failures and inactivity')
    commands.add_parser('definition-drill', help='test offline ClamAV database replacement and rollback in private copies')
    commands.add_parser('flatpak-drill', help='test interrupted updates and offline restoration in a temporary Flatpak installation')
    commands.add_parser('package-drill', help='test isolated dpkg upgrade and rollback using Bubblewrap')
    commands.add_parser('recovery-drill', help='interrupt and restore a disposable fixture in isolated state')
    commands.add_parser('pilot-drill', help='run disposable recovery checks and record local pilot evidence')
    commands.add_parser('pilot', help='show seven local days of daily scan evidence')
    commands.add_parser('status', help='show observation and stop state')
    commands.add_parser('stop', help='persistently stop new background work')
    commands.add_parser('resume', help='resume observation')
    commands.add_parser('prune', help='delete local reports older than 30 days')
    maintenance = commands.add_parser('maintenance', help='pause/resume nonessential work')
    maintenance.add_argument('mode', choices=('on', 'off'))
    vault_parser = commands.add_parser('vault', help='owner-approved file moves after the observation pilot')
    vault_commands = vault_parser.add_subparsers(dest='vault_command', required=True)
    for name in ('enable', 'disable', 'list'):
        vault_commands.add_parser(name)
    isolate = vault_commands.add_parser('request')
    isolate.add_argument('report_id')
    isolate.add_argument('finding', type=positive)
    vault_commands.add_parser('restore-request').add_argument('id')
    apply_move = vault_commands.add_parser('apply')
    apply_move.add_argument('id')
    apply_move.add_argument('fingerprint')
    quarantine = commands.add_parser('quarantine-preview', help='recheck a numbered Downloads detection without moving it')
    quarantine.add_argument('report_id')
    quarantine.add_argument('finding', type=positive, help='finding number, starting at 1')
    quarantine.add_argument('--request', action='store_true', help='record a review-only request')
    flatpak = commands.add_parser('flatpak-preview', help='recheck an exact Flatpak inventory offer')
    flatpak.add_argument('report_id')
    flatpak.add_argument('installation', choices=('user', 'system'))
    flatpak.add_argument('ref', help='full flatpak_ref from the inventory')
    flatpak.add_argument('--request', action='store_true', help='queue this offer for review only')
    definitions = commands.add_parser('definition-preview', help='review local ClamAV definition refresh scope')
    definitions.add_argument('--request', action='store_true', help='record a review-only request')
    auth = commands.add_parser('auth-check', help='test polkit for an approved APT or ClamAV review without installation')
    auth.add_argument('request_id')
    auth.add_argument('fingerprint')
    verify = commands.add_parser('update-verify', help='check installed packages or ClamAV definitions after review')
    verify.add_argument('request_id')
    update = commands.add_parser('update-preview', help='simulate one cached APT upgrade and its dependencies')
    update.add_argument('package')
    update.add_argument('--request', action='store_true', help='record a simulation-only review request')
    preview = commands.add_parser('preview', help='preview a proposed action JSON file; never executes it')
    preview.add_argument('file', type=Path)
    preview.add_argument('--request', action='store_true', help='record an expiring review request')
    decision = commands.add_parser('decide', help='record a decision; does not execute actions')
    decision.add_argument('id')
    decision.add_argument('fingerprint', help='fingerprint of the exact displayed action')
    decision.add_argument('decision', choices=('approve', 'deny'))
    requests = commands.add_parser('requests', help='list pending decisions and unused file move approvals')
    requests.add_argument('--page', type=positive, default=1)
    revoke = commands.add_parser('revoke', help='withdraw one unused file move approval')
    revoke.add_argument('id')
    revoke.add_argument('fingerprint')
    commands.add_parser('audit', help='show local action/control audit history')
    dashboard = commands.add_parser('dashboard', help='serve local reports and alert controls')
    dashboard.add_argument('--port', type=positive, default=8765)
    reviews = commands.add_parser('review', help='manage opt-in Codex subscription reviews')
    review_commands = reviews.add_subparsers(dest='review_command', required=True)
    review_commands.add_parser('enable', help='allow redacted reports to be sent through Codex')
    review_commands.add_parser('disable', help='stop new cloud review requests')
    review_commands.add_parser('status', help='show review configuration')
    queue_parser = review_commands.add_parser('queue', help='show all retained reviews or one page')
    queue_parser.add_argument('--state', choices=('all', 'pending', 'reviewing', 'failed', 'reviewed'), default='all')
    queue_parser.add_argument('--page', type=positive, help='show a numbered page with counts')
    run_review = review_commands.add_parser('run', help='process due reviews; must be enabled first')
    run_review.add_argument('--limit', type=positive, default=1)
    export_review = review_commands.add_parser('export', help='export redacted evidence and review instructions')
    export_review.add_argument('id')
    import_review = review_commands.add_parser('import', help='validate and store a manual ChatGPT review')
    import_review.add_argument('id')
    import_review.add_argument('file', type=Path)
    integrity = commands.add_parser('integrity', help='capture, accept and check file-integrity baselines')
    integrity_commands = integrity.add_subparsers(dest='integrity_command', required=True)
    capture = integrity_commands.add_parser('capture', help='create a baseline preview without accepting it')
    capture.add_argument('paths', nargs='+')
    capture.add_argument('--max-bytes', type=positive, default=16 * 1024 * 1024)
    accept = integrity_commands.add_parser('accept', help='accept the exact unchanged preview')
    accept.add_argument('id')
    accept.add_argument('fingerprint')
    integrity_commands.add_parser('list', help='list local baseline IDs')
    show = integrity_commands.add_parser('show', help='show baseline details')
    show.add_argument('id')
    check = integrity_commands.add_parser('check', help='compare files to an accepted baseline')
    check.add_argument('id')
    watch = integrity_commands.add_parser('watch', help='watch an accepted baseline and record changed observations')
    watch.add_argument('id')
    watch.add_argument('--interval', type=positive, default=60)
    wazuh = commands.add_parser('wazuh', help='import local Wazuh 4.x manager alert exports')
    wazuh_commands = wazuh.add_subparsers(dest='wazuh_command', required=True)
    ingest = wazuh_commands.add_parser('import', help='read a bounded alerts.json export')
    ingest.add_argument('file', type=Path)
    ingest.add_argument('--source', default='local-manager', help='stable local alias for deduplication')
    follow = wazuh_commands.add_parser('watch', help='follow a local Wazuh manager NDJSON stream')
    follow.add_argument('file', type=Path)
    follow.add_argument('--source', default='local-manager')
    follow.add_argument('--interval', type=positive, default=5)
    wazuh_commands.add_parser('holds', help='list reports preserved for trusted-environment review')
    release = wazuh_commands.add_parser('release', help='release a preservation hold after owner review')
    release.add_argument('id')
    release.add_argument('--reason', required=True)
    commands.add_parser('open-dashboard', help='open the installed desktop dashboard')
    desktop = commands.add_parser('desktop', help='run dashboard and interactive desktop alerts')
    desktop.add_argument('--tray', action='store_true', help='show GTK 3 tray controls')
    desktop.add_argument('--port', type=positive, default=8765)
    alerts = commands.add_parser('alerts', help='list or acknowledge local alerts')
    alert_commands = alerts.add_subparsers(dest='alert_command', required=True)
    listing = alert_commands.add_parser('list')
    listing.add_argument('--all', action='store_true')
    for name in ('dismiss', 'snooze'):
        choice = alert_commands.add_parser(name)
        choice.add_argument('id')
        if name == 'snooze':
            choice.add_argument('--minutes', type=positive, default=15)
    system = commands.add_parser('system', help='collect read-only configuration evidence and monthly comparisons')
    system_commands = system.add_subparsers(dest='system_command', required=True)
    for name in ('collect', 'capture', 'list'):
        system_commands.add_parser(name)
    for name in ('show', 'check'):
        sub = system_commands.add_parser(name)
        sub.add_argument('id')
    acceptance = system_commands.add_parser('accept')
    acceptance.add_argument('id')
    acceptance.add_argument('fingerprint')
    acceptance.add_argument('--accept-missing-evidence', action='store_true')
    jobs = commands.add_parser('jobs', help='durable weekly scans with AC and resource gates')
    job_commands = jobs.add_subparsers(dest='job_command', required=True)
    configure = job_commands.add_parser('configure-weekly', help='enable a due weekly scan for explicit scope (default: local filesystem)')
    configure.add_argument('folders', nargs='*', default=['/'])
    planning = job_commands.add_parser('plan-updates', help='schedule read-only weekly APT and Flatpak checks')
    planning.add_argument('packages', nargs='+')
    for name in ('status', 'run', 'disable-weekly', 'disable-planning'):
        job_commands.add_parser(name)
    args = parser.parse_args(argv)
    if args.command in ('dashboard', 'desktop') and args.port > 65535:
        parser.error('port must be between 1 and 65535')
    previous_mask = os.umask(0o077)
    try:
        if args.command == 'definition-drill':
            from .definition_drill import drill
            print(json.dumps(drill(), indent=2))
            return 0
        if args.command == 'flatpak-drill':
            from .flatpak_drill import drill
            print(json.dumps(drill(), indent=2))
            return 0
        if args.command == 'package-drill':
            from .package_drill import drill
            print(json.dumps(drill(), indent=2))
            return 0
        if args.command == 'recovery-drill':
            from .recovery import drill
            print(json.dumps(drill(), indent=2))
            return 0
        store = Store(args.state_dir)
        if args.command == 'watch-app':
            from .application import watch
            return watch(store, args.alias, args.program, umask=previous_mask,
                         connection=args.connection_code, timeouts=args.timeout_code, discovery=args.discovery_code,
                         dependency=args.dependency, allow_refresh=args.allow_discovery_refresh,
                         permissions=args.permission_code)
        policy = Policy(store)
        if args.command == 'discovery-refresh':
            from .discovery import action, configure
            if args.refresh_mode == 'preview':
                result = policy.preview(action(args.host))
            elif args.refresh_mode == 'status':
                grant = store.setting('discovery_refresh')
                result = {'enabled': bool(grant), 'host': grant['host'] if grant else None}
            else:
                result = configure(store, args.host if args.refresh_mode == 'enable' else None)
            print(json.dumps(result, indent=2))
            return 0
        if args.command in ('diagnose', 'failed-services'):
            if store.setting('emergency_stop', False):
                return 3
            incidents = Incidents(store)
            if args.command == 'diagnose':
                result = incidents.record(args.application, args.symptom, args.dependency)
            else:
                result = incidents.poll()
                recent = incidents.recent_failures()
                result['reports'].extend(recent['reports'])
                result['unverified'] += recent['unverified']
            print(json.dumps(result, indent=2))
            return 1 if result.get('unverified') else 0
        if args.command in ('snap-checks', 'flatpak-checks'):
            key = args.command.replace('-', '_')
            if args.mode != 'status':
                store.set_setting(key, args.mode == 'on')
            print(json.dumps({key: store.setting(key, False)}))
            return 0
        if args.command in ('inventory', 'health'):
            if args.command == 'health':
                from .health import collect
            else:
                from .inventory import collect
            try:
                result = collect(store)
            except InterruptedError:
                return 3
            print(json.dumps(redacted(result), indent=2))
            return 2 if result['status'] == 'failed' else 1 if result['status'] == 'incomplete' else 0
        if args.command == 'watchdog':
            from .watchdog import check as check_workers
            policy.expire_requests()
            results = check_workers(store)
            print(json.dumps(results, indent=2))
            return 2 if 'unavailable' in results.values() else 0
        if args.command == 'pilot-drill':
            from .pilot_drill import run
            result = run(store)
            print(json.dumps(result, indent=2))
            return 0 if result['state'] == 'passed' else 2
        if args.command == 'pilot':
            print(json.dumps(pilot_status(store), indent=2))
            return 0
        if args.command == 'jobs':
            scheduler = Jobs(store)
            if args.job_command in ('plan-updates', 'disable-planning'):
                from .maintenance import configure, disable
                result = configure(scheduler, args.packages) if args.job_command == 'plan-updates' else disable(scheduler)
            elif args.job_command == 'configure-weekly':
                result = scheduler.configure(args.folders)
            elif args.job_command == 'disable-weekly':
                result = scheduler.disable()
            elif args.job_command == 'status':
                result = scheduler.status()
            else:
                def cancel_job(signum, frame):
                    scheduler.cancel_requested = True
                previous = {sig: signal.signal(sig, cancel_job) for sig in (signal.SIGINT, signal.SIGTERM)}
                try:
                    result = scheduler.run()
                finally:
                    for sig, handler in previous.items():
                        signal.signal(sig, handler)
            print(json.dumps(result, indent=2))
            states = {result.get('state'), result.get('update_plan', {}).get('state')}
            return 2 if states & {'incomplete', 'failed'} else 3 if 'deferred' in states else 0
        if args.command == 'system':
            collector = SystemReview(store)
            if args.system_command in ('collect', 'capture', 'accept', 'check') and store.setting('emergency_stop', False):
                print('Emergency stop is active.', file=sys.stderr)
                return 3
            if args.system_command == 'collect':
                result = collector.collect()
            elif args.system_command == 'capture':
                result = collector.capture()
            elif args.system_command == 'accept':
                result = collector.accept(args.id, args.fingerprint, args.accept_missing_evidence)
            elif args.system_command == 'show':
                result = collector.get(args.id)
            elif args.system_command == 'list':
                result = collector.list()
            else:
                result = collector.check(args.id)
            print(json.dumps(result, indent=2))
            if args.system_command in ('collect', 'check'):
                return 2 if result['status'] != 'completed' else 1 if result['findings'] else 0
            return 0
        if args.command == 'open-dashboard':
            from .launcher import launch
            return launch()
        if args.command == 'desktop':
            from .desktop import run_desktop
            run_desktop(store, args.port, args.tray)
            return 0
        if args.command == 'alerts':
            alerts = Alerts(store)
            if args.alert_command == 'list':
                result = alerts.items(active_only=not args.all)
            else:
                result = alerts.choose(args.id, args.alert_command, getattr(args, 'minutes', 15))
            print(json.dumps(result, indent=2))
            return 0
        if args.command == 'wazuh':
            adapter = Wazuh(store)
            if args.wazuh_command == 'watch':
                try:
                    for result in adapter.watch(args.file, args.source, args.interval):
                        print(json.dumps(redacted(result)), flush=True)
                except KeyboardInterrupt:
                    pass
            elif args.wazuh_command == 'holds':
                print(json.dumps(store.held_reports(), indent=2))
            elif args.wazuh_command == 'release':
                print(json.dumps(adapter.release(args.id, args.reason), indent=2))
            elif args.wazuh_command == 'import':
                if store.setting('emergency_stop', False):
                    print('Emergency stop is active.', file=sys.stderr)
                    return 3
                result = adapter.ingest(args.file, args.source)
                print(json.dumps(result, indent=2))
                return 2 if result['status'] != 'completed' else 1 if result['findings'] else 0
            return 0
        if args.command == 'integrity':
            integrity = Integrity(store)
            if args.integrity_command in ('capture', 'accept', 'check') and store.setting('emergency_stop', False):
                print('Emergency stop is active.', file=sys.stderr)
                return 3
            if args.integrity_command == 'capture':
                result = integrity.capture(args.paths, args.max_bytes)
                print(json.dumps(result, indent=2))
                return 2 if result['snapshot']['skipped'] else 0
            if args.integrity_command == 'accept':
                print(json.dumps(integrity.accept(args.id, args.fingerprint), indent=2))
            elif args.integrity_command == 'show':
                print(json.dumps(integrity.get(args.id), indent=2))
            elif args.integrity_command == 'list':
                print(json.dumps(integrity.list(), indent=2))
            elif args.integrity_command == 'watch':
                previous_handler = signal.signal(signal.SIGTERM, signal.default_int_handler)
                try:
                    for result in integrity.watch(args.id, args.interval):
                        print(json.dumps(result), flush=True)
                except KeyboardInterrupt:
                    pass
                finally:
                    signal.signal(signal.SIGTERM, previous_handler)
            elif args.integrity_command == 'check':
                result = integrity.check(args.id)
                print(json.dumps(result, indent=2))
                return 2 if result['status'] != 'completed' else 1 if result['findings'] else 0
            return 0
        if args.command == 'review':
            queue = ReviewQueue(store)
            if args.review_command in ('enable', 'disable'):
                queue.configure(args.review_command == 'enable')
                print(json.dumps(queue.status(), indent=2))
            elif args.review_command == 'status':
                print(json.dumps(queue.status(), indent=2))
            elif args.review_command == 'queue':
                result = queue.page(args.state, args.page) if args.page else queue.items(-1, args.state)
                print(json.dumps(result, indent=2))
            elif args.review_command == 'export':
                print(json.dumps(queue.export(args.id), indent=2))
            elif args.review_command == 'import':
                with args.file.open('rb') as imported:
                    result = queue.import_response(args.id, imported.read(65537))
                print(json.dumps(result, indent=2))
            elif args.review_command == 'run':
                if not queue.status()['enabled']:
                    print('Cloud review is disabled. Inspect review export, then use review enable.', file=sys.stderr)
                    return 3
                result = queue.run(limit=args.limit)
                print(json.dumps(result, indent=2))
                return 2 if any(item['state'] == 'failed' for item in result) else 0
            return 0
        if args.command == 'dashboard':
            from .dashboard import DashboardServer
            with DashboardServer(store, args.port) as server:
                print('Local dashboard: ' + server.launch_url, flush=True)
                print('Keep this session link private. Press Ctrl+C to stop.', flush=True)
                try:
                    server.serve_forever()
                except KeyboardInterrupt:
                    pass
            return 0
        if args.command == 'scan':
            context = daily_context(args.scanner, args.folders)
            controls = policy.scan_controls()
            with (store.directory / 'scan.lock').open('a') as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    if context and not controls():
                        print('Daily scan deferred because another scan is running.', file=sys.stderr)
                        return 75  # systemd retries this temporary failure
                    print('A scan is already running.', file=sys.stderr)
                    return 3
                if controls():
                    print('Scanning is paused by emergency stop or maintenance mode.', file=sys.stderr)
                    return 3
                result = None
                next_control_check = 0
                def scan_stop_reason():
                    nonlocal next_control_check
                    if time.monotonic() < next_control_check:
                        return None
                    next_control_check = time.monotonic() + 1
                    return controls()
                for attempt in range(2 if args.retry else 1):
                    if controls():
                        break
                    result = scan(args.folders, args.scanner, args.timeout, stop_reason=scan_stop_reason)
                    annotate(result, context)
                    result['attempt'] = attempt + 1
                    store.save(result)
                    print(json.dumps(result, indent=2))
                    if result.get('deferred_reason') or result['status'] != 'failed':
                        break
                store.prune()
                policy.prune()
                if result is None:
                    return 3
                return 2 if result['status'] != 'completed' else 1 if result['findings'] else 0
        if args.command == 'history':
            print(json.dumps([redacted(r) for r in store.reports(args.limit)], indent=2))
        elif args.command == 'report':
            result = store.get(args.id)
            if result is None:
                print('Report not found.', file=sys.stderr)
                return 2
            print(json.dumps(redacted(result) if args.redacted else result, indent=2))
        elif args.command in ('stop', 'resume'):
            policy.control('emergency_stop', args.command == 'stop')
            print('Emergency stop active; scans halt at their next safe check.' if args.command == 'stop' else 'Observation resumed.')
        elif args.command == 'status':
            print(json.dumps({'mode': 'observation', 'vault_enabled': store.setting('vault_enabled', False), 'emergency_stop': store.setting('emergency_stop', False),
                              'maintenance_mode': store.setting('maintenance_mode', False),
                              'state_directory': str(store.directory), 'cloud_review_enabled': ReviewQueue(store).status()['enabled']}, indent=2))
        elif args.command == 'maintenance':
            policy.control('maintenance_mode', args.mode == 'on')
            print('Maintenance mode ' + args.mode)
        elif args.command == 'vault':
            from . import vault
            if args.vault_command in ('enable', 'disable'):
                vault.enable(store, args.vault_command == 'enable')
                result = {'vault_enabled': store.setting('vault_enabled')}
            elif args.vault_command == 'list':
                result = vault.inspect_moves(store)
            elif args.vault_command == 'apply':
                result = vault.apply(store, args.id, args.fingerprint)
            else:
                action = (vault.plan(store, args.report_id, args.finding) if args.vault_command == 'request'
                          else vault.plan(store, restore=args.id))
                result = policy.request(action)
            print(json.dumps(result, indent=2))
            if isinstance(result, dict) and result.get('phase') == 'review_required':
                return 3
        elif args.command == 'quarantine-preview':
            from .quarantine import quarantine_preview
            action = quarantine_preview(store, args.report_id, args.finding)
            print(json.dumps(policy.request(action) if args.request else policy.preview(action), indent=2))
        elif args.command == 'auth-check':
            from .auth_check import check, confirm_terminal
            result = check(policy, args.request_id, args.fingerprint, confirm_terminal)
            print(json.dumps(result, indent=2))
            return 0 if result['state'] == 'checked' else 3
        elif args.command == 'update-verify':
            from .updates import verify_update
            result = verify_update(policy, args.request_id)
            print(json.dumps(result, indent=2))
            return 0 if result['verified'] else 1
        elif args.command == 'flatpak-preview':
            from .updates import flatpak_preview
            guard = policy.scan_controls()
            action = flatpak_preview(store, args.report_id, args.installation, args.ref)
            result = policy.request(action, review_guard=guard) if args.request else policy.preview(action)
            print(json.dumps(result, indent=2))
        elif args.command in ('update-preview', 'definition-preview'):
            from .updates import apt_preview, definition_preview
            if store.setting('emergency_stop', False):
                return 3
            action = apt_preview(args.package) if args.command == "update-preview" else definition_preview()
            print(json.dumps(policy.request(action) if args.request else policy.preview(action), indent=2))
        elif args.command == 'preview':
            data = json.loads(args.file.read_text())
            if not isinstance(data, dict):
                raise ValueError('Action file must contain a JSON object')
            if isinstance(data.get('parameters'), dict) and data['parameters'].get('adapter') == 'owner_file_move':
                raise ValueError('Use the dedicated vault request command')
            try:
                action = Action(**data)
            except TypeError as exc:
                raise ValueError('Invalid action fields: ' + str(exc)) from exc
            print(json.dumps(policy.request(action) if args.request else policy.preview(action), indent=2))
        elif args.command == 'decide':
            result = policy.decide(args.id, args.fingerprint, args.decision == 'approve')
            print(json.dumps(result, indent=2))
            if result['state'] in ('expired', 'invalidated', 'cancelled'):
                return 3
        elif args.command == 'requests':
            print(json.dumps(policy.open_requests(args.page), indent=2))
        elif args.command == 'revoke':
            print(json.dumps(policy.revoke_move(args.id, args.fingerprint), indent=2))
        elif args.command == 'audit':
            print(json.dumps(policy.history(), indent=2))
        elif args.command == 'prune':
            policy.prune()
            print(f'Removed {store.prune()} expired reports.')
        return 0
    except (OSError, ValueError, sqlite3.Error, ReviewError) as exc:
        print(f'Koios Sentinel: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
