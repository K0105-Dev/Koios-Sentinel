"""Koios Sentinel command-line interface."""
import argparse
import fcntl
from importlib.metadata import PackageNotFoundError, version
import json
import os
from pathlib import Path
import sys

from .scanner import scan
from .store import Store, redacted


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
    commands.add_parser('status', help='show observation and stop state')
    commands.add_parser('stop', help='persistently stop new background work')
    commands.add_parser('resume', help='resume observation')
    commands.add_parser('prune', help='delete local reports older than 30 days')
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        store = Store(args.state_dir)
        if args.command == 'scan':
            with (store.directory / 'scan.lock').open('a') as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    print('A scan is already running.', file=sys.stderr)
                    return 3
                if store.setting('emergency_stop', False):
                    print('Emergency stop is active. Run resume to allow scanning.', file=sys.stderr)
                    return 3
                result = None
                for attempt in range(2 if args.retry else 1):
                    if store.setting('emergency_stop', False):
                        break
                    result = scan(args.folders, args.scanner, args.timeout)
                    result['attempt'] = attempt + 1
                    store.save(result)
                    print(json.dumps(result, indent=2))
                    if result['status'] != 'failed':
                        break
                store.prune()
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
            store.set_setting('emergency_stop', args.command == 'stop')
            print('Emergency stop active; active scans may finish.' if args.command == 'stop' else 'Observation resumed.')
        elif args.command == 'status':
            print(json.dumps({'mode': 'observation', 'emergency_stop': store.setting('emergency_stop', False),
                              'state_directory': str(store.directory), 'cloud_review_enabled': False}, indent=2))
        elif args.command == 'prune':
            print(f'Removed {store.prune()} expired reports.')
        return 0
    except (OSError, ValueError) as exc:
        print(f'Koios Sentinel: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
