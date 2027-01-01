"""Bounded, unprivileged Linux evidence collection for monthly configuration reviews."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import uuid

from .events import new_report, finish_report
from .integrity import file_record, fingerprint
from .policy import Policy
from .scanner import utcnow

CHECKS = ('updates', 'firewall', 'encryption', 'administrators', 'startup')
MAX_OUTPUT = 2 * 1024 * 1024


def command(argv, timeout=10, *, merge_errors=False):
    """Fixed argv only; no shell, privilege escalation, refresh or install commands."""
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        try:
            result = subprocess.run(argv, stdout=output, stderr=output if merge_errors else errors, timeout=timeout,
                                    env=dict(os.environ, LC_ALL='C'), check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {'ok': False, 'text': '', 'reason': type(exc).__name__}
        output.seek(0)
        data = output.read(MAX_OUTPUT + 1)
        if len(data) > MAX_OUTPUT:
            return {'ok': False, 'text': '', 'reason': 'Output exceeded collection limit'}
        if result.returncode != 0:
            return {'ok': False, 'text': '', 'reason': f'Command exited with code {result.returncode}; access or backend may be unavailable'}
        return {'ok': True, 'text': data.decode('utf-8', errors='replace'), 'reason': None}


def observed(data, limitations=(), missing=()):
    return {'status': 'partial' if missing else 'available', 'data': data,
            'limitations': list(limitations), 'missing': list(missing)}


def unavailable(reason):
    return {'status': 'unavailable', 'data': None, 'limitations': [], 'missing': [reason]}


class LinuxCollector:
    def __init__(self, runner=command, config_home=None, system_autostart='/etc/xdg/autostart'):
        self.runner = runner
        self.config_home = Path(config_home) if config_home else Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config'))
        self.system_autostart = Path(system_autostart)

    def updates(self):
        result = self.runner(['apt', 'list', '--upgradable'])
        if not result['ok']:
            return unavailable(result['reason'])
        updates, missing = [], []
        for line in result['text'].splitlines():
            if not line.strip() or line.startswith('Listing'):
                continue
            match = re.fullmatch(r'([^/]+)/\S+\s+(\S+)\s+\S+\s+\[upgradable from: (.+)\]', line.strip())
            if match:
                updates.append({'package': match[1], 'candidate': match[2], 'installed': match[3], 'classification': 'unclassified'})
            else:
                missing.append('An APT update entry could not be interpreted')
        # Other app ecosystems are explicitly missing, even when APT reports no updates.
        parsed_updates = None if missing else sorted(updates, key=lambda item: item['package'])
        missing.append('Non-APT software and updaters were not inventoried')
        return observed({'backend': 'apt_cache', 'updates': parsed_updates},
                        ['Uses existing APT metadata only; no repository refresh was performed.',
                         'Security classification and repository freshness are not established.'], missing)

    def firewall(self):
        result = self.runner(['nft', '--json', 'list', 'ruleset'])
        if not result['ok']:
            return unavailable(result['reason'])
        try:
            data = json.loads(result['text'])
            if not isinstance(data, dict) or not isinstance(data.get('nftables'), list):
                raise ValueError('Not an nftables ruleset')
            def stable(value, parent=None):
                if isinstance(value, dict):
                    return {key: stable(item, key) for key, item in value.items()
                            if key != 'handle' and not (parent == 'counter' and key in ('packets', 'bytes'))}
                if isinstance(value, list):
                    return [stable(item) for item in value]
                return value
            if any(not isinstance(item, dict) for item in data['nftables']):
                raise ValueError('Invalid ruleset entry')
            rules = [stable(item) for item in data['nftables'] if isinstance(item, dict) and 'metainfo' not in item]
        except (ValueError, RecursionError):
            return unavailable('Unrecognized nftables JSON output')
        return observed({'backend': 'nftables', 'ruleset': rules},
                        ['Scope is the visible nftables ruleset; runtime counters and handles are excluded.'],
                        ['Other firewall backends and network namespaces were not assessed'])

    def encryption(self):
        result = self.runner(['lsblk', '--json', '--paths', '--output', 'NAME,TYPE,FSTYPE,MOUNTPOINTS'])
        if not result['ok']:
            return unavailable(result['reason'])
        try:
            tree = json.loads(result['text'])
            if not isinstance(tree, dict) or not isinstance(tree.get('blockdevices'), list):
                raise ValueError('Not a block device listing')
            roots = []
            def visit(devices, encrypted=False):
                for device in devices:
                    if not isinstance(device, dict):
                        raise ValueError('Invalid device record')
                    if not isinstance(device.get('name'), str) or not device['name']:
                        raise ValueError('Missing device identity')
                    crypt = encrypted or device.get('type') == 'crypt'
                    mounts = device.get('mountpoints') or []
                    if not isinstance(mounts, list):
                        raise ValueError('Invalid mountpoints')
                    if '/' in mounts:
                        roots.append({'device': device.get('name'), 'encrypted_mapping_detected': crypt})
                    children = device.get('children') or []
                    if not isinstance(children, list):
                        raise ValueError('Invalid device children')
                    visit(children, crypt)
            visit(tree['blockdevices'])
            if not roots:
                return unavailable('Root filesystem could not be mapped to a visible block-device ancestry')
        except (ValueError, RecursionError):
            return unavailable('Unrecognized block-device JSON output')
        return observed({'scope': 'root_filesystem', 'roots': sorted(roots, key=lambda item: str(item['device']))},
                        ['A crypt mapping is evidence of a mapped encrypted layer, not an audit of cipher settings or key protection.'],
                        ['Other mounts, swap, hardware encryption and offline storage were not assessed'])

    def administrators(self):
        groups = self.runner(['getent', 'group'])
        users = self.runner(['getent', 'passwd'])
        if not groups['ok'] or not users['ok'] or not users['text'].strip():
            return unavailable('Account/group enumeration was unavailable')
        try:
            selected = {}
            for line in groups['text'].splitlines():
                fields = line.split(':')
                if len(fields) != 4:
                    raise ValueError('Invalid group entry')
                if fields[0] in ('sudo', 'wheel', 'admin'):
                    selected[fields[0]] = {'gid': int(fields[2]), 'members': set(filter(None, fields[3].split(',')))}
            root_users = []
            for line in users['text'].splitlines():
                fields = line.split(':')
                if len(fields) != 7:
                    raise ValueError('Invalid user entry')
                uid, gid = int(fields[2]), int(fields[3])
                if uid == 0:
                    root_users.append(fields[0])
                for group in selected.values():
                    if gid == group['gid']:
                        group['members'].add(fields[0])
            data = {'uid_zero_accounts': sorted(root_users),
                    'groups': {name: sorted(group['members']) for name, group in sorted(selected.items())}}
        except ValueError:
            return unavailable('Account/group entries could not be interpreted')
        return observed(data, ['Records UID-zero accounts and conventional admin-group memberships.'],
                        ['Individual sudoers rules, polkit policies and remote authorization were not audited'])

    def startup(self):
        data, missing = {}, []
        for label, prefix in (('system_units', []), ('user_units', ['--user'])):
            result = self.runner(['systemctl', *prefix, 'list-unit-files', '--state=enabled,enabled-runtime', '--no-legend', '--no-pager', '--plain'])
            units = []
            if not result['ok']:
                missing.append(label + ': ' + result['reason'])
                data[label] = None
                continue
            invalid = False
            for line in result['text'].splitlines():
                fields = line.split()
                if len(fields) < 2 or fields[1] not in ('enabled', 'enabled-runtime'):
                    if line.strip():
                        missing.append('Unrecognized ' + label + ' entry')
                        invalid = True
                    continue
                units.append({'unit': fields[0], 'state': fields[1]})
            data[label] = None if invalid else sorted(units, key=lambda item: item['unit'])
        entries = {}
        autostart_missing_before = len(missing)
        for directory in (self.system_autostart, self.config_home / 'autostart'):
            try:
                with os.scandir(directory) as files:
                    for number, item in enumerate(files):
                        if number >= 10000:
                            missing.append('Autostart enumeration exceeded its limit')
                            break
                        if item.name.endswith('.desktop'):
                            try:
                                info = file_record(Path(item.path), 1024 * 1024)
                                entries[item.path] = {'sha256': info['sha256'], 'mode': info['mode'], 'uid': info['uid'], 'gid': info['gid']}
                            except (OSError, ValueError):
                                missing.append('An autostart entry was unreadable or unsupported')
            except FileNotFoundError:
                pass
            except OSError:
                missing.append('An autostart directory was unavailable')
        data['autostart_entries'] = entries if len(missing) == autostart_missing_before else None
        return observed(data, ['Scope: enabled system/user systemd units and XDG autostart entries.'],
                        missing + ['Cron, shell profiles and application-specific startup mechanisms were not assessed'])

    def collect(self):
        report = new_report('system_snapshot', CHECKS, 'checks')
        report['observations'] = {}
        for name in CHECKS:
            try:
                result = getattr(self, name)()
            except (OSError, ValueError, RecursionError):
                result = unavailable('Collector could not establish this check')
            report['observations'][name] = result
            report['coverage']['discovered'] += 1
            if result['status'] != 'unavailable':
                report['coverage']['checked'] += 1
            for reason in result['missing']:
                report['skipped'].append({'path': name, 'reason': reason})
        if not report['coverage']['checked']:
            report['errors'].append('None of the requested checks was available')
        return finish_report(report)


def baseline_material(report):
    return {name: report['observations'][name] for name in CHECKS}


class SystemReview:
    def __init__(self, store, collector=None):
        self.store = store
        self.collector = collector or LinuxCollector()
        Policy(store)
        with store.connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS system_baselines (
                id TEXT PRIMARY KEY, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                fingerprint TEXT NOT NULL, body TEXT NOT NULL, accepted_at TEXT)''')

    def collect(self):
        report = self.collector.collect()
        self.store.save(report)
        self.store.prune()
        return report

    def capture(self):
        report = self.collector.collect()
        material = baseline_material(report)
        identifier = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        with self.store.connect() as db:
            db.execute('INSERT INTO system_baselines VALUES (?, ?, ?, ?, ?, NULL)',
                       (identifier, now.isoformat(), (now + timedelta(minutes=15)).isoformat(), fingerprint(material), json.dumps(material)))
            Policy._audit(db, 'system_baseline_proposed', details={'baseline_id': identifier, 'missing_checks': sum(value['status'] != 'available' for value in material.values())})
        return self.get(identifier)

    def get(self, identifier):
        with self.store.connect() as db:
            db.row_factory = sqlite3.Row
            row = db.execute('SELECT * FROM system_baselines WHERE id = ?', (identifier,)).fetchone()
        if row is None:
            raise ValueError('System baseline not found')
        result = dict(row)
        result['observations'] = json.loads(result.pop('body'))
        if fingerprint(result['observations']) != result['fingerprint']:
            raise ValueError('System baseline failed its consistency check')
        return result

    def accept(self, identifier, displayed_fingerprint, accept_missing=False):
        baseline = self.get(identifier)
        if baseline['accepted_at']:
            raise ValueError('Baseline is already accepted')
        if baseline['expires_at'] <= utcnow() or baseline['fingerprint'] != displayed_fingerprint:
            raise ValueError('Baseline preview changed or expired')
        if all(value['status'] == 'unavailable' for value in baseline['observations'].values()):
            raise ValueError('Cannot accept a baseline with no collected evidence')
        if not accept_missing and any(value['status'] != 'available' for value in baseline['observations'].values()):
            raise ValueError('Missing evidence requires explicit --accept-missing-evidence acknowledgement')
        if fingerprint(baseline_material(self.collector.collect())) != displayed_fingerprint:
            raise ValueError('System configuration changed since capture; capture it again')
        with self.store.connect() as db:
            result = db.execute('UPDATE system_baselines SET accepted_at = ? WHERE id = ? AND accepted_at IS NULL AND expires_at > ?',
                                (utcnow(), identifier, utcnow()))
            if not result.rowcount:
                raise ValueError('Baseline acceptance is no longer valid')
            Policy._audit(db, 'system_baseline_accepted', details={'baseline_id': identifier, 'missing_evidence_acknowledged': accept_missing})
        return self.get(identifier)

    def check(self, identifier):
        baseline = self.get(identifier)
        if not baseline['accepted_at']:
            raise ValueError('Accept this baseline before monthly comparison')
        report = self.collector.collect()
        report['event_type'] = 'monthly_review'
        report['baseline_id'] = identifier
        report['changed_checks'] = []
        for name in CHECKS:
            current, previous = report['observations'][name], baseline['observations'][name]
            if current['status'] == 'unavailable':
                continue  # Missing evidence must never be described as a return to a safe state.
            if previous['status'] == 'unavailable':
                report['findings'].append({'kind': 'new_evidence', 'check': name, 'summary': 'Evidence is now available for ' + name})
                report['changed_checks'].append(name)
            else:
                before, after = previous['data'], current['data']
                # None marks an unavailable subcheck, never a proven removal.
                comparable = [key for key in after if after[key] is not None and before.get(key) is not None]
                changed = any(after[key] != before[key] for key in comparable)
                gained = any(after[key] is not None and before.get(key) is None for key in after)
                if gained:
                    report['findings'].append({'kind': 'new_evidence', 'check': name, 'summary': 'Additional evidence is now available for ' + name})
                    report['changed_checks'].append(name)
                if not changed:
                    continue
                report['findings'].append({'kind': 'configuration_drift', 'check': name,
                                          'summary': name.capitalize() + ' differs from the accepted baseline',
                                          'before': previous['data'], 'after': current['data']})
                report['changed_checks'].append(name)
        report['changed_checks'] = sorted(set(report['changed_checks']))
        finish_report(report)
        self.store.save(report)
        self.store.prune()
        return report

    def list(self):
        with self.store.connect() as db:
            return [{'id': row[0], 'created_at': row[1], 'accepted_at': row[2], 'fingerprint': row[3]}
                    for row in db.execute('SELECT id, created_at, accepted_at, fingerprint FROM system_baselines ORDER BY created_at DESC')]
