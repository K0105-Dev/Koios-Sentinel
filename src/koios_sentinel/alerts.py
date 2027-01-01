"""Durable desktop alerts. Alert controls never grant action approval."""
from datetime import datetime, timedelta, timezone
import html
import json
import sqlite3
import subprocess
import uuid

from .scanner import utcnow


def enqueue(db, report_id, kind):
    if kind not in ('urgent_finding', 'rootcheck', 'scan_failed', 'monthly_review', 'integrity_change'):
        raise ValueError('Unsupported alert kind')
    now = utcnow()
    db.execute('''INSERT OR IGNORE INTO alerts (id, report_id, kind, created_at, due_at)
        VALUES (?, ?, ?, ?, ?)''', (str(uuid.uuid4()), report_id, kind, now, now))


def enqueue_report(db, report):
    if report['event_type'] == 'integrity' and report.get('integrity_alert'):
        enqueue(db, report['id'], 'integrity_change')
    elif report['severity'] == 'urgent':
        enqueue(db, report['id'], 'rootcheck' if report.get('rootkit_indicator_count', 0) else 'urgent_finding')
    elif report['event_type'] == 'scan' and report['status'] == 'failed' and report.get('attempt', 1) >= 2 and not report.get('deferred_reason'):
        enqueue(db, report['id'], 'scan_failed')


def notification_text(report, kind, device_alias='This device'):
    headings = {'integrity_change': 'File integrity needs review', 'urgent_finding': 'Urgent finding', 'rootcheck': 'Rootcheck evidence needs review',
                'scan_failed': 'Scan failed after retry', 'monthly_review': 'Monthly review ready'}
    if report.get('event_type') == 'vault_recovery':
        headings['urgent_finding'] = 'File move needs review'
    if report.get('event_type') == 'watchdog':
        headings['urgent_finding'] = 'Scheduled worker needs attention'
    findings, gaps = len(report['findings']), len(report['skipped'])
    body = (f'{device_alias}: {headings[kind]}.\n'
            f"{findings} {'finding' if findings == 1 else 'findings'}, "
            f"{gaps} coverage {'gap' if gaps == 1 else 'gaps'}. "
            f"Status: {report['status']}.\nReport: {report['id']}")
    if kind == 'integrity_change':
        counts = report['change_counts']
        body += (f"\n{counts['added']} added, {counts['modified']} modified, "
                 f"{counts['deleted']} deleted, {counts['missing']} missing."
                 "\nReview local evidence. Changes can be legitimate.")
    if report.get('event_type') == 'incident':
        from .incidents import SERVICE_RESULTS
        reason = report.get('evidence', {}).get('service_result')
        if 'main_exit_status' in report.get('evidence', {}):
            if report.get('symptom') == 'timeout':
                body += '\nRepeated application timeouts within ten minutes.'
            elif report.get('symptom') == 'discovery':
                body += '\nAn application returned a code mapped to device discovery failure.'
            elif report.get('symptom') == 'connection':
                body += '\nAn application reported a connection failure.'
        if report.get('evidence', {}).get('launch_denied'):
            body += '\nThe operating system denied application launch.'
        elif report.get('symptom') == 'permission_denied':
            body += '\nAn application reported an access denial.'
        if report.get('evidence', {}).get('apparmor_denials'):
            body += '\nAppArmor logged a denial during this run. The cause remains unconfirmed.'
        if report.get('symptom') == 'unexpected_exit':
            facts = report.get('evidence', {})
            if type(facts.get('main_signal')) is int:
                body += f"\nApplication terminated by signal {facts['main_signal']}."
            elif type(facts.get('main_exit_status')) is int:
                body += f"\nApplication returned code {facts['main_exit_status']}. This can be expected."
        if reason in SERVICE_RESULTS:
            body += '\n' + SERVICE_RESULTS[reason]
    if kind == 'rootcheck':
        body += '\nReview from a trusted environment; this indicator does not prove compromise.'
    return 'Koios Sentinel', html.escape(body)


class NotificationError(Exception):
    pass


class DesktopNotifier:
    timeout = 65

    def __init__(self, executable='notify-send'):
        self.executable = executable

    @staticmethod
    def close(notification_id):
        if notification_id and notification_id.isdecimal():
            try:
                subprocess.run(['gdbus', 'call', '--session', '--dest', 'org.freedesktop.Notifications',
                    '--object-path', '/org/freedesktop/Notifications',
                    '--method', 'org.freedesktop.Notifications.CloseNotification', notification_id],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass

    def show(self, report, kind, device_alias='This device'):
        title, body = notification_text(report, kind, device_alias)
        command = [self.executable, '--app-name=Koios Sentinel', '--print-id', '--wait',
                   '--urgency=critical' if kind in ('urgent_finding', 'rootcheck') else '--urgency=normal',
                   '--expire-time=60000', '--action=details=View details',
                   '--action=snooze=Remind me later', '--action=dismiss=Dismiss', title, body]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired as exc:
            output = exc.stdout.decode(errors='replace') if isinstance(exc.stdout, bytes) else exc.stdout or ''
            identifier = next((line for line in output.splitlines() if line.isdecimal()), None)
            self.close(identifier)
            if not identifier:
                raise NotificationError('notification_timeout') from exc
            return 'delivered'
        except OSError as exc:
            raise NotificationError('notification_service_unavailable') from exc
        if result.returncode:
            raise NotificationError('notification_failed')
        actions = [line.strip() for line in result.stdout.splitlines()]
        for action in reversed(actions):
            if action in ('details', 'snooze', 'dismiss'):
                return action
        return 'delivered'


class Alerts:
    def __init__(self, store):
        self.store = store
        from .policy import Policy
        self.policy = Policy(store)
        # Backfill pre-existing urgent reports when upgrading; uniqueness prevents re-alerting.
        with store.connect() as db:
            for row in db.execute("SELECT body FROM reports WHERE (severity = 'urgent' OR status = 'failed') AND id NOT IN (SELECT report_id FROM alerts)").fetchall():
                enqueue_report(db, json.loads(row[0]))

    def items(self, active_only=True):
        where = "WHERE alerts.state NOT IN ('dismissed', 'viewed')" if active_only else ''
        with self.store.connect() as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute(f'''SELECT alerts.id, report_id, kind, alerts.state,
                created_at, due_at, attempts, last_error, delivered_at, reports.severity
                FROM alerts JOIN reports ON reports.id = alerts.report_id {where}
                ORDER BY CASE reports.severity WHEN 'urgent' THEN 0 ELSE 1 END, created_at''')]

    def choose(self, identifier, action, minutes=15, lease_token=None):
        if action not in ('dismiss', 'snooze', 'details', 'delivered'):
            raise ValueError('Unsupported alert action')
        if type(minutes) is not int or not 1 <= minutes <= 1440:
            raise ValueError('Reminder delay must be 1–1440 minutes')
        state = {'dismiss': 'dismissed', 'snooze': 'snoozed', 'details': 'viewed', 'delivered': 'delivered'}[action]
        due = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat() if action == 'snooze' else utcnow()
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT report_id, state, lease_token FROM alerts WHERE id = ?', (identifier,)).fetchone()
            if row is None:
                if lease_token is not None:
                    return None
                raise ValueError('Alert not found')
            if lease_token is not None and (row[1] != 'delivering' or row[2] != lease_token):
                return None
            db.execute('''UPDATE alerts SET state = ?, due_at = ?, lease_token = NULL, lease_until = NULL,
                last_error = NULL, delivered_at = ? WHERE id = ?''', (state, due, utcnow(), identifier))
            self.policy._audit(db, 'alert_' + action, details={'alert_id': identifier, 'report_id': row[0]})
            return {'id': identifier, 'report_id': row[0], 'state': state}

    def claim(self, lease_seconds=90):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            now = utcnow()
            db.execute("UPDATE alerts SET state = 'pending', lease_token = NULL, lease_until = NULL WHERE state = 'delivering' AND lease_until <= ?", (now,))
            if db.execute("SELECT 1 FROM alerts WHERE state = 'delivering'").fetchone():
                return None
            row = db.execute('''SELECT alerts.id, kind, reports.body, attempts FROM alerts JOIN reports
                ON reports.id = alerts.report_id WHERE alerts.state IN ('pending', 'snoozed', 'failed') AND due_at <= ?
                ORDER BY CASE reports.severity WHEN 'urgent' THEN 0 ELSE 1 END, created_at LIMIT 1''', (now,)).fetchone()
            if row is None:
                return None
            token = str(uuid.uuid4())
            until = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).isoformat()
            db.execute("UPDATE alerts SET state = 'delivering', attempts = attempts + 1, lease_token = ?, lease_until = ? WHERE id = ?", (token, until, row[0]))
            return {'id': row[0], 'kind': row[1], 'report': json.loads(row[2]), 'attempt': row[3] + 1, 'lease_token': token}

    def fail(self, claim, category):
        due = (datetime.now(timezone.utc) + timedelta(seconds=min(3600, 60 * 2 ** min(claim['attempt'] - 1, 6)))).isoformat()
        with self.store.connect() as db:
            db.execute('''UPDATE alerts SET state = 'failed', last_error = ?, due_at = ?, lease_token = NULL,
                lease_until = NULL WHERE id = ? AND state = 'delivering' AND lease_token = ?''',
                (category, due, claim['id'], claim['lease_token']))

    def deliver_one(self, notifier=None, open_details=None):
        notifier = notifier or DesktopNotifier()
        claim = self.claim(notifier.timeout + 30)
        if claim is None:
            return None
        try:
            action = notifier.show(claim['report'], claim['kind'], self.store.setting('device_alias', 'This device'))
            if action == 'details':
                if open_details is None or open_details(claim['report']['id']) is False:
                    action = 'delivered'  # Keep it visible if no browser could be opened.
            return self.choose(claim['id'], action, lease_token=claim['lease_token'])
        except NotificationError as exc:
            self.fail(claim, str(exc))
            return {'id': claim['id'], 'state': 'failed', 'error': str(exc)}
