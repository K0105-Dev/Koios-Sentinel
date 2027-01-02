"""Private local report history and durable review queue."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3


def default_state_dir():
    return Path(os.environ.get('XDG_STATE_HOME', Path.home() / '.local/state')) / 'koios-sentinel'


class Store:
    def __init__(self, directory=None):
        self.directory = Path(directory) if directory else default_state_dir()
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = self.directory / 'sentinel.sqlite3'
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        os.chmod(self.path, 0o600)
        with self.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY, started_at TEXT NOT NULL,
                    status TEXT NOT NULL, severity TEXT NOT NULL, body TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS inventory_history ON reports(started_at)
                    WHERE json_extract(body,'$.event_type')='inventory';
                CREATE TABLE IF NOT EXISTS application_timeouts (
                    app TEXT NOT NULL, dependency TEXT NOT NULL, observed TEXT NOT NULL,
                    PRIMARY KEY(app, dependency));
                CREATE TABLE IF NOT EXISTS reviews (
                    report_id TEXT PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
                    state TEXT NOT NULL DEFAULT 'pending', result TEXT);
                CREATE TABLE IF NOT EXISTS report_holds (
                    report_id TEXT PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
                    reason TEXT NOT NULL, created_at TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY, report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
                    kind TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
                    created_at TEXT NOT NULL, due_at TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT,
                    lease_token TEXT, lease_until TEXT, delivered_at TEXT,
                    UNIQUE (report_id, kind));
                CREATE TABLE IF NOT EXISTS finding_labels (
                    report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
                    finding INTEGER NOT NULL, label TEXT NOT NULL, revision INTEGER NOT NULL,
                    PRIMARY KEY(report_id, finding));
                CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            ''')

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.execute('PRAGMA foreign_keys = ON')
        db.execute('PRAGMA secure_delete = ON')
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def insert_report(db, report, hold_reason=None):
        db.execute('INSERT INTO reports VALUES (?, ?, ?, ?, ?)',
                   (report['id'], report['started_at'], report['status'], report['severity'], json.dumps(report)))
        db.execute('INSERT INTO reviews (report_id) VALUES (?)', (report['id'],))
        from .alerts import enqueue_report
        enqueue_report(db, report)
        if hold_reason:
            db.execute('INSERT INTO report_holds VALUES (?, ?, ?)',
                       (report['id'], hold_reason, datetime.now(timezone.utc).isoformat()))

    def save(self, report, hold_reason=None):
        with self.connect() as db:
            self.insert_report(db, report, hold_reason)

    def held_reports(self):
        with self.connect() as db:
            return [{'report': redacted(json.loads(row[0])), 'reason': row[1], 'held_at': row[2]}
                    for row in db.execute('SELECT reports.body, report_holds.reason, report_holds.created_at FROM report_holds JOIN reports ON reports.id = report_holds.report_id ORDER BY report_holds.created_at DESC')]

    def reports(self, limit=20):
        with self.connect() as db:
            return [json.loads(row[0]) for row in db.execute(
                'SELECT body FROM reports ORDER BY started_at DESC, rowid DESC LIMIT ?', (limit,))]

    def get(self, report_id):
        with self.connect() as db:
            row = db.execute('SELECT body FROM reports WHERE id = ?', (report_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def setting(self, key, default=None):
        with self.connect() as db:
            row = db.execute('SELECT value FROM settings WHERE key = ?', (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set_setting(self, key, value):
        with self.connect() as db:
            db.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)', (key, json.dumps(value)))

    def prune(self, days=30):
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        with self.connect() as db:
            db.execute('DELETE FROM application_timeouts WHERE observed < ?',
                       ((datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat(),))
            count = db.execute('DELETE FROM reports WHERE started_at < ? AND id NOT IN (SELECT report_id FROM report_holds)', (cutoff,)).rowcount
            if db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'integrity_baselines'").fetchone():
                db.execute('DELETE FROM integrity_baselines WHERE accepted_at IS NULL AND created_at < ?', (cutoff,))
            if db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'system_baselines'").fetchone():
                db.execute('DELETE FROM system_baselines WHERE accepted_at IS NULL AND created_at < ?', (cutoff,))
        return count


def redacted(report):
    """Allowlist only. No arbitrary paths, hashes, evidence strings or scanner output."""
    result = {key: report[key] for key in (
        'schema_version', 'id', 'event_type', 'started_at', 'finished_at', 'status', 'severity')}
    result.update(skipped_count=len(report['skipped']), finding_count=len(report['findings']),
                  error_count=len(report['errors']))
    if report['event_type'] == 'scan':
        result.update(files_discovered=report['files_discovered'], files_scanned=report['files_scanned'],
                      coverage={'unit': 'files', 'discovered': report['files_discovered'], 'checked': report['files_scanned']},
                      signature_age_hours=report['signature']['age_hours'], signature_stale=report['signature']['stale'])
    else:
        if report['event_type'] == 'defender':
            age = report.get('signature_age_hours')
            result.update(signature_age_hours=age, signature_stale=None if age is None else age > 48)
        coverage = report['coverage']
        if coverage['unit'] not in ('files', 'alerts', 'checks'):
            raise ValueError('Unsupported coverage unit')
        result['coverage'] = {key: coverage[key] for key in ('unit', 'discovered', 'checked')}
        if report['event_type'] in ('system_snapshot', 'monthly_review') and 'observations' in report:
            result['checks_summary'] = {name: {'status': report['observations'][name]['status'],
                                              'changed': name in report.get('changed_checks', [])}
                for name in ('updates', 'firewall', 'encryption', 'administrators', 'startup')}
        if report['event_type'] == 'incident':
            result['affected_app_count'] = len(report['affected_apps'])
        if report['event_type'] == 'inventory':
            result['package_counts'] = {key: report['package_counts'][key] for key in (
                'installed', 'review_required', 'updater_unverified', 'update_unknown', 'no_cached_offer')}
            if 'flatpak_no_offer' in report['package_counts']:
                result['package_counts']['flatpak_no_offer'] = report['package_counts']['flatpak_no_offer']
            if 'snap_no_offer' in report['package_counts']:
                result['package_counts']['snap_no_offer'] = report['package_counts']['snap_no_offer']
        if report['event_type'] == 'wazuh':
            result.update({key: report[key] for key in ('duplicate_count', 'ignored_count', 'rootkit_indicator_count', 'integrity_alert_count')})
        if report['event_type'] == 'integrity':
            result['change_counts'] = {key: report['change_counts'].get(key, 0)
                                       for key in ('added', 'modified', 'deleted', 'missing')}
    return result
