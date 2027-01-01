"""Bounded import of Wazuh 4.x manager alerts.json exports.

An imported rootcheck alert is evidence for review, not confirmation of a rootkit.
No manager installation, remote access, quarantine, or remediation is performed.
"""
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import stat
import time

from .events import new_report, finish_report
from .policy import Policy

MAX_LINE = 1024 * 1024
MAX_INPUT = 16 * 1024 * 1024
MAX_ALERTS = 10000


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError('Non-finite JSON number')


def validate(alert):
    if not isinstance(alert, dict):
        raise ValueError('Expected a Wazuh alert object')
    for key in ('id', 'timestamp'):
        if not isinstance(alert.get(key), str) or not 1 <= len(alert[key]) <= 256:
            raise ValueError('Missing or invalid Wazuh event identity/timestamp')
    try:
        stamp = datetime.fromisoformat(alert['timestamp'])
        if stamp.tzinfo is None:
            raise ValueError('Missing timezone')
    except ValueError as exc:
        raise ValueError('Invalid Wazuh timestamp') from exc
    agent, rule = alert.get('agent'), alert.get('rule')
    if not isinstance(agent, dict) or not isinstance(agent.get('id'), str):
        raise ValueError('Missing Wazuh agent identity')
    if not isinstance(rule, dict) or type(rule.get('level')) is not int or not 0 <= rule['level'] <= 16:
        raise ValueError('Missing or invalid Wazuh 4.x rule severity')
    groups = rule.get('groups')
    if not isinstance(groups, list) or len(groups) > 100 or any(not isinstance(group, str) for group in groups):
        raise ValueError('Invalid Wazuh rule groups')
    if not isinstance(rule.get('description'), str) or len(rule['description']) > 8192:
        raise ValueError('Invalid Wazuh rule description')
    if 'rootcheck' in groups and rule['level'] > 0:
        return 'rootkit_indicator'
    if 'syscheck' in groups or any(group.startswith('syscheck_') for group in groups):
        details = alert.get('syscheck')
        if not isinstance(details, dict) or not isinstance(details.get('path'), str) or not details['path']:
            raise ValueError('Missing file-integrity path')
        return 'integrity_alert'
    return None


def anchor(stream, offset):
    # Check the last committed bytes to detect copy-truncate followed by rapid regrowth.
    size = min(256, offset)
    data = os.pread(stream.fileno(), size, offset - size)
    if len(data) != size:
        raise ValueError('Source shortened during read')
    return hashlib.sha256(data).hexdigest()


def read_position(stream, path, prior, report):
    info = os.fstat(stream.fileno())
    identity = [info.st_dev, info.st_ino]
    offset = prior.get('offset', 0)
    discard = prior.get('discarding', False)
    if 'identity' in prior and (prior['identity'] != identity or info.st_size < offset
                                 or prior['anchor'] != anchor(stream, offset)):
        report['skipped'].append({'path': str(path), 'reason': 'Source rotated or rewritten. Unread prior records may be missing.'})
        offset, discard = 0, False
    stream.seek(offset)
    return dict(path=str(path), identity=identity, offset=offset, discarding=discard)


def open_feed(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    stream = os.fdopen(fd, 'rb')
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('Alert input must be a regular file')
    except BaseException:
        stream.close()
        raise
    return stream


class Wazuh:
    def __init__(self, store):
        self.store = store
        Policy(store)
        with store.connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS wazuh_imported (
                source TEXT NOT NULL, digest TEXT NOT NULL,
                report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
                PRIMARY KEY (source, digest))''')

            db.execute("""CREATE TABLE IF NOT EXISTS wazuh_positions (
                source TEXT PRIMARY KEY, position TEXT NOT NULL)""")

    def watch(self, path, source='local-manager', interval=5):
        if interval < 1:
            raise ValueError('Polling interval must be positive')
        path = Path(path).expanduser().absolute()
        stream = None
        cutoff = None
        try:
            while True:
                if self.store.setting('emergency_stop', False):
                    if stream is not None:
                        stream.close()
                        stream = None
                else:
                    if stream is None:
                        try:
                            stream = open_feed(path)
                            cutoff = None
                        except (OSError, ValueError):
                            # Let ingest record one outage and preserve the checkpoint.
                            pass
                    report = self.ingest(path, source, incremental=True, _stream=stream)
                    if stream is not None:
                        info = os.fstat(stream.fileno())
                        try:
                            rotated = not os.path.samestat(info, path.lstat())
                        except OSError:
                            rotated = True
                        # Freeze the target so a writer still using the old file
                        # cannot starve the replacement. Skip an incomplete tail.
                        if rotated and cutoff is None:
                            cutoff = info.st_size
                        drained = cutoff is not None and (report is None or report.get('end_offset', 0) >= cutoff)
                        if (report and report['errors']) or drained:
                            stream.close()
                            stream = None
                            if report is None:
                                continue
                    if report is not None:
                        yield report
                time.sleep(interval)
        finally:
            if stream is not None:
                stream.close()

    def ingest(self, path, source='local-manager', *, incremental=False, _stream=None):
        if not isinstance(source, str) or not 1 <= len(source) <= 200:
            raise ValueError('Use a nonempty source alias of at most 200 characters')
        path = Path(path).expanduser().absolute()
        report = new_report('wazuh', [str(path)], 'alerts')
        report.update(source_alias=source, duplicate_count=0, ignored_count=0,
                      rootkit_indicator_count=0, integrity_alert_count=0,
                      limitations=['Coverage describes this imported alert export, not the state of an endpoint.',
                                   'Rootcheck indicators require investigation from a trusted environment; they do not prove compromise.'])
        candidates = []
        consumed = 0
        previous = None
        position = {}
        if incremental:
            if self.store.setting('emergency_stop', False):
                return None
            with self.store.connect() as db:
                previous = db.execute('SELECT position FROM wazuh_positions WHERE source=?', (source,)).fetchone()
            position = json.loads(previous[0]) if previous else {}
            if position.get('path', str(path)) != str(path):
                raise ValueError('Use a distinct alias for each watched path')
        try:
            # A duplicate gives this batch its own buffer while the watcher
            # retains the inode. read_position always seeks to the committed offset.
            with (open_feed(path) if _stream is None else os.fdopen(os.dup(_stream.fileno()), 'rb')) as incoming:
                if incremental:
                    position = read_position(incoming, path, position, report)
                    report['start_offset'] = position['offset']
                for number in range(1, MAX_ALERTS + 2):
                    if incremental and (number > MAX_ALERTS or consumed >= MAX_INPUT):
                        break
                    line = incoming.readline(min(MAX_LINE, MAX_INPUT - consumed) + 1)
                    if not line:
                        break
                    if incremental:
                        if consumed + len(line) > MAX_INPUT:
                            incoming.seek(-len(line), 1)
                            break
                        complete = line.endswith(b'\n')
                        if position['discarding'] or len(line) > MAX_LINE:
                            if not position['discarding']:
                                report['coverage']['discovered'] += 1
                                report['skipped'].append({'path': str(path), 'reason': 'Oversized alert skipped'})
                            position['discarding'] = not complete
                            consumed += len(line)
                            continue
                        if not complete:
                            incoming.seek(-len(line), 1)
                            break
                    consumed += len(line)
                    if number > MAX_ALERTS or consumed > MAX_INPUT or len(line) > MAX_LINE:
                        report['errors'].append('Import stopped at its bounded input limit; remaining input was not processed')
                        break
                    if not line.strip():
                        continue
                    report['coverage']['discovered'] += 1
                    try:
                        alert = json.loads(line, object_pairs_hook=unique_object, parse_constant=reject_constant)
                        kind = validate(alert)
                    except (ValueError, UnicodeError, RecursionError) as exc:
                        # Do not embed malformed input or parser excerpts in error messages.
                        report['skipped'].append({'path': str(path), 'line': number, 'reason': 'Invalid or unsupported Wazuh 4.x alert'})
                        continue
                    report['coverage']['checked'] += 1
                    if kind is None:
                        report['ignored_count'] += 1
                        continue
                    digest = hashlib.sha256(json.dumps(alert, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                    candidates.append((digest, kind, alert))
                if incremental:
                    position['offset'] = incoming.tell()
                    position['anchor'] = anchor(incoming, position['offset'])
                    report['end_offset'] = position['offset']
        except (OSError, ValueError) as exc:
            if incremental:
                position = json.loads(previous[0]) if previous else {'path': str(path)}
                if position.get('unavailable'):
                    return None
                position['unavailable'] = True
            report['errors'].append(str(exc))
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if incremental:
                current = db.execute('SELECT position FROM wazuh_positions WHERE source=?', (source,)).fetchone()
                if current != previous or db.execute("SELECT 1 FROM settings WHERE key='emergency_stop' AND value='true'").fetchone():
                    return None
                encoded = json.dumps(position, sort_keys=True)
                if current != (encoded,):
                    db.execute('INSERT OR REPLACE INTO wazuh_positions VALUES (?,?)', (source, encoded))
                if not report['coverage']['discovered'] and not report['errors'] and not report['skipped']:
                    return None
            seen = set()
            imported = []
            for digest, kind, alert in candidates:
                if digest in seen or db.execute('SELECT 1 FROM wazuh_imported WHERE source = ? AND digest = ?', (source, digest)).fetchone():
                    report['duplicate_count'] += 1
                    continue
                seen.add(digest)
                imported.append(digest)
                finding = {'kind': kind, 'summary': alert['rule']['description'],
                           'source_event_id': alert['id'], 'observed_at': alert['timestamp'],
                           'evidence': alert}
                if kind == 'rootkit_indicator':
                    report['rootkit_indicator_count'] += 1
                    report['severity'] = 'urgent'
                    finding['next_step'] = 'review_in_trusted_environment'
                    finding['summary'] = 'Rootcheck indicator: ' + finding['summary']
                else:
                    report['integrity_alert_count'] += 1
                    finding['path'] = alert['syscheck']['path']
                    if alert['rule']['level'] >= 12:
                        report['severity'] = 'urgent'
                report['findings'].append(finding)
            finish_report(report)
            hold = 'suspected_rootkit_evidence' if report['rootkit_indicator_count'] else None
            self.store.insert_report(db, report, hold_reason=hold)
            for digest in imported:
                db.execute('INSERT INTO wazuh_imported VALUES (?, ?, ?)', (source, digest, report['id']))
            Policy._audit(db, 'wazuh_alerts_imported', details={'report_id': report['id'], 'new_findings': len(report['findings']),
                          'duplicates': report['duplicate_count'], 'evidence_held': bool(hold)})
        self.store.prune()
        return report

    def release(self, report_id, reason):
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 2000:
            raise ValueError('A review reason is required to release held evidence')
        with self.store.connect() as db:
            changed = db.execute('DELETE FROM report_holds WHERE report_id = ?', (report_id,))
            if not changed.rowcount:
                raise ValueError('No preservation hold exists for this report')
            Policy._audit(db, 'evidence_hold_released', details={'report_id': report_id, 'owner_reason': reason})
        return {'report_id': report_id, 'hold_released': True,
                'retention': 'Normal 30-day retention applies; this does not mark the device safe.'}
