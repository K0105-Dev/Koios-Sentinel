import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from koios_sentinel.alerts import Alerts, DesktopNotifier, NotificationError, notification_text
from koios_sentinel.events import new_report, finish_report
from koios_sentinel.store import Store


def urgent_report():
    report = new_report('integrity', ['/private/customer'], 'files')
    report.update(severity='urgent', findings=[{'path':'/private/customer', 'summary':'private evidence'}],
                  change_counts={'added':0,'modified':1,'deleted':0,'missing':0})
    report['coverage'].update(discovered=1, checked=1)
    return finish_report(report)


class FakeNotifier:
    timeout = 1
    def __init__(self, action='dismiss', fail=False):
        self.action = action
        self.fail = fail
        self.calls = 0
    def show(self, *args):
        self.calls += 1
        if self.fail:
            raise NotificationError('notification_service_unavailable')
        return self.action


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name))
        self.alerts = Alerts(self.store)
        self.report = urgent_report()
        self.store.save(self.report, hold_reason='test_evidence')

    def test_urgent_enqueue_is_atomic_and_unique(self):
        self.assertEqual(len(self.alerts.items()), 1)
        self.assertEqual(len(Alerts(self.store).items()), 1)
        self.assertEqual(self.alerts.items()[0]['report_id'], self.report['id'])
        self.assertNotIn('private/customer', json.dumps(self.alerts.items()))

    def test_dismiss_does_not_delete_report_hold_or_grant_approval(self):
        self.alerts.deliver_one(FakeNotifier())
        self.assertEqual(self.alerts.items(), [])
        self.assertIsNotNone(self.store.get(self.report['id']))
        self.assertEqual(len(self.store.held_reports()), 1)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM action_requests').fetchone()[0], 0)

    def test_snooze_persists_and_becomes_due_again(self):
        notifier = FakeNotifier('snooze')
        self.alerts.deliver_one(notifier)
        self.assertEqual(self.alerts.items()[0]['state'], 'snoozed')
        self.assertIsNone(Alerts(Store(self.store.directory)).deliver_one(notifier))
        with self.store.connect() as db:
            db.execute("UPDATE alerts SET due_at = '2000-01-01T00:00:00+00:00'")
        self.assertIsNotNone(self.alerts.deliver_one(FakeNotifier('dismiss')))

    def test_failed_delivery_is_retained_with_backoff(self):
        notifier = FakeNotifier(fail=True)
        self.assertEqual(self.alerts.deliver_one(notifier)['state'], 'failed')
        self.assertIsNone(self.alerts.deliver_one(notifier))
        self.assertEqual(notifier.calls, 1)
        self.assertEqual(self.alerts.items()[0]['last_error'], 'notification_service_unavailable')

    def test_interrupted_delivery_and_stale_callback(self):
        old = self.alerts.claim()
        self.assertIsNone(self.alerts.claim())
        with self.store.connect() as db:
            db.execute("UPDATE alerts SET lease_until = '2000-01-01T00:00:00+00:00'")
        new = self.alerts.claim()
        self.assertIsNone(self.alerts.choose(old['id'], 'dismiss', lease_token=old['lease_token']))
        self.assertEqual(self.alerts.choose(new['id'], 'dismiss', lease_token=new['lease_token'])['state'], 'dismissed')

    def test_dashboard_choice_overrides_inflight_notification(self):
        old = self.alerts.claim()
        self.alerts.choose(old['id'], 'snooze')
        self.assertIsNone(self.alerts.choose(old['id'], 'dismiss', lease_token=old['lease_token']))
        self.assertEqual(self.alerts.items()[0]['state'], 'snoozed')
        with self.store.connect() as db:
            db.execute('DELETE FROM reports WHERE id = ?', (self.report['id'],))
        self.assertIsNone(self.alerts.choose(old['id'], 'dismiss', lease_token=old['lease_token']))

    def test_alerts_continue_during_stop_and_maintenance(self):
        self.store.set_setting('emergency_stop', True)
        self.store.set_setting('maintenance_mode', True)
        self.assertIsNotNone(self.alerts.deliver_one(FakeNotifier()))

    def test_details_callback_and_browser_failure(self):
        calls = []
        result = self.alerts.deliver_one(FakeNotifier('details'), lambda identifier: calls.append(identifier))
        self.assertEqual(result['state'], 'viewed')
        self.assertEqual(calls, [self.report['id']])
        self.alerts.choose(result['id'], 'snooze', 1)
        with self.store.connect() as db:
            db.execute("UPDATE alerts SET due_at = '2000-01-01T00:00:00+00:00'")
        result = self.alerts.deliver_one(FakeNotifier('details'), lambda _: False)
        self.assertEqual(result['state'], 'delivered')

    def test_notification_text_excludes_private_evidence_and_escapes_alias(self):
        title, body = notification_text(self.report, 'urgent_finding', '<private-device>')
        self.assertNotIn('/private/customer', body)
        self.assertNotIn('private evidence', body)
        self.assertIn('&lt;private-device&gt;', body)

    def test_notifier_actions_and_timeout(self):
        with patch('koios_sentinel.alerts.subprocess.run', return_value=subprocess.CompletedProcess([], 0, '42\nsnooze\n', '')) as run:
            self.assertEqual(DesktopNotifier().show(self.report, 'urgent_finding'), 'snooze')
            self.assertIn('--action=details=View details', run.call_args.args[0])
        with patch('koios_sentinel.alerts.subprocess.run', side_effect=subprocess.TimeoutExpired('notify-send', 65, output=b'42\n')), patch.object(DesktopNotifier, 'close') as close:
            self.assertEqual(DesktopNotifier().show(self.report, 'urgent_finding'), 'delivered')
            close.assert_called_once_with('42')

    def test_failed_scan_alert_only_after_retry(self):
        first = urgent_report()
        first.update(event_type='scan', severity='warning', status='failed', attempt=1)
        self.store.save(first)
        self.assertEqual(len(self.alerts.items()), 1)
        second = urgent_report()
        second.update(event_type='scan', severity='warning', status='failed', attempt=2)
        self.store.save(second)
        self.assertEqual(len(self.alerts.items()), 2)
        self.assertIn('scan_failed', [item['kind'] for item in self.alerts.items()])


if __name__ == '__main__':
    unittest.main()
