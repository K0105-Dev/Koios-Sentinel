from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from koios_sentinel.incidents import Incidents
from koios_sentinel.store import Store, redacted


class IncidentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(Path(tmp.name))
        self.now = datetime.now(timezone.utc)
        self.facts = dict(network='link_up', memory_pressure=False)
        self.inc = Incidents(self.store, lambda: self.facts.copy(), lambda: self.now.isoformat())

    def test_outcomes_are_per_incident_and_do_not_change_reports(self):
        first = self.inc.record('Files', 'discovery', 'private alias')
        self.inc.outcome(first['id'], 'refreshed_discovery', 'failed')
        recheck = self.inc.recheck(first['id'])
        self.inc.outcome(recheck['id'], 'refreshed_discovery', 'worked')
        self.assertEqual(self.inc.history(first)['current']['result'], 'worked')
        self.assertEqual(self.store.get(first['id']), first)
        self.assertNotIn('refreshed_discovery', json.dumps(redacted(recheck)))
        self.now += timedelta(minutes=15)
        later = self.inc.record('Files', 'discovery', 'private alias')
        self.assertEqual(self.inc.history(later)['prior'],
                         [dict(step='refreshed_discovery', worked=1, total=1)])
        for args in [('Print', 'discovery', 'private alias'), ('Files', 'timeout', 'private alias'),
                     ('Files', 'discovery', 'other alias')]:
            self.assertFalse(self.inc.history(self.inc.record(*args))['prior'])
        self.facts['network'] = 'links_down'
        self.assertFalse(self.inc.history(self.inc.record('Files','discovery','private alias'))['prior'])
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM action_requests').fetchone()[0], 0)
            db.execute('DELETE FROM reports WHERE id=?', (recheck['id'],))
        self.assertFalse(self.inc.history(later)['prior'])

    def test_outcomes_reject_unsupported_steps_and_record_failures(self):
        report = self.inc.record('service', 'failed_service')
        for step, result in [('reconnected_idle','worked'), ('restart','worked'), ('waited','approve')]:
            with self.assertRaises(ValueError):
                self.inc.outcome(report['id'], step, result)
        self.inc.outcome(report['id'], 'waited', 'failed')
        self.now += timedelta(minutes=15)
        later = self.inc.record('service', 'failed_service')
        self.assertEqual(self.inc.history(later)['prior'], [dict(step='waited', worked=0, total=1)])

    def test_shared_dependency_one_alert_immutable_reports(self):
        first = self.inc.record('private-print', 'discovery', 'office-device')
        second = self.inc.record('private-share', 'timeout', 'office-device')
        self.assertEqual(first['id'], second['incident_id'])
        self.assertEqual(self.store.get(first['id']), first)
        self.assertEqual(redacted(second)['affected_app_count'], 2)
        for secret in ('private', 'office-device', first['id']):
            self.assertNotIn(secret, json.dumps(redacted(second)))
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM alerts').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT count(*) FROM reviews').fetchone()[0], 2)

    def test_isolation_and_expiry(self):
        a = self.inc.record('print', 'timeout', 'device1')
        b = self.inc.record('print', 'timeout', 'device2')
        c = self.inc.record('print', 'permission_denied', 'device1')
        self.now += timedelta(minutes=11)
        d = self.inc.record('print', 'timeout', 'device1')
        self.assertEqual(len({r['incident_id'] for r in (a,b,c,d)}), 4)

    def test_outage_and_unknown_evidence(self):
        self.facts['network'] = 'links_down'
        a = self.inc.record('print', 'discovery', 'device1')
        b = self.inc.record('share', 'connection', 'device2')
        self.assertEqual(a['incident_id'], b['incident_id'])
        self.facts['network'] = None
        c = self.inc.record('share', 'connection', 'device2')
        self.assertNotEqual(c['incident_id'], b['incident_id'])
        self.assertEqual(c['status'], 'incomplete')

    def test_journal_catches_transient_failure_once_and_excludes_private_fields(self):
        entry = dict(USER_UNIT='private.service', USER_INVOCATION_ID='a'*32,
                     UNIT_RESULT='exit-code', __REALTIME_TIMESTAMP='1798698916200811',
                     MESSAGE='secret', COREDUMP='secret')
        def journal(argv):
            self.assertIn('_EXE=/usr/lib/systemd/systemd', argv)
            self.assertIn('--output-fields=USER_UNIT,USER_INVOCATION_ID,UNIT_RESULT', argv)
            return dict(ok=True, text=json.dumps(entry))
        first = self.inc.recent_failures(journal)
        self.assertEqual(first['unverified'], 0)
        report = self.store.get(first['reports'][0])
        self.assertEqual(report['evidence']['service_state'], 'failed_at_event')
        self.assertEqual(report['evidence']['service_result'], 'exit-code')
        self.assertNotIn('secret', json.dumps(report))
        self.assertNotIn('private.service', json.dumps(redacted(report)))
        self.assertEqual(self.inc.recent_failures(journal)['reports'], [])
        self.assertIsNone(self.inc.record('private.service', 'failed_service',
                                          source_id='private.service/' + 'a'*32))
        entry['USER_INVOCATION_ID'] = 'b'*32
        second = self.store.get(self.inc.recent_failures(journal)['reports'][0])
        self.assertEqual(second['incident_id'], report['incident_id'])
        self.assertNotEqual(second['severity'], 'urgent')

    def test_journal_rejects_invalid_rows_and_respects_stop(self):
        self.assertEqual(self.inc.recent_failures(lambda _: dict(ok=False))['unverified'], 1)
        self.assertEqual(self.inc.recent_failures(lambda _: dict(ok=True, text='{}\nnot-json\n[]')),
                         dict(reports=[], unverified=3))
        self.store.set_setting('emergency_stop', True)
        with self.assertRaises(ValueError):
            self.inc.recent_failures(lambda _: self.fail('journal read during stop'))

    def test_failed_service_recheck_and_dedup(self):
        def runner(argv):
            if 'list-units' in argv:
                return dict(ok=True, text='[{"unit":"test.service"},{"unit":"--bad.service"}]')
            return dict(ok=True, text='ActiveState=failed\nInvocationID=' + '1'*32)
        self.assertEqual(len(self.inc.poll(runner)['reports']), 1)
        self.assertEqual(self.inc.poll(runner), {'reports': [], 'unverified': 1})
        self.store.set_setting('emergency_stop', True)
        with self.assertRaises(ValueError):
            self.inc.poll(runner)

    def test_failed_service_diagnostics_run_once_and_keep_details_local(self):
        from unittest.mock import Mock
        from koios_sentinel.alerts import notification_text
        self.inc.probe = Mock(return_value=self.facts)
        def runner(argv):
            if 'list-units' in argv:
                return dict(ok=True, text='[{"unit":"private.service"}]')
            self.assertIn('Result', argv[-1])
            return dict(ok=True, text='ActiveState=failed\nInvocationID=' + 'a'*32 +
                        '\nResult=core-dump\nExecMainCode=3\nExecMainStatus=11\nPrivate=secret')
        report = self.store.get(self.inc.poll(runner)['reports'][0])
        self.assertEqual(self.inc.poll(runner)['reports'], [])
        self.inc.probe.assert_called_once()
        self.assertEqual(report['evidence']['main_signal'], 11)
        self.assertNotIn('secret', json.dumps(report))
        self.assertNotIn('core-dump', json.dumps(redacted(report)))
        popup = notification_text(report, 'urgent_finding')[1]
        self.assertIn('core dump', popup)
        self.assertNotIn('private.service', popup)

    def test_oom_needs_corroboration_to_group_across_services(self):
        def failure(app, reason):
            return self.inc.record(app, 'failed_service', service_fields={'Result': reason})['incident_id']
        self.assertNotEqual(failure('a', 'oom-kill'), failure('b', 'oom-kill'))
        self.facts['memory_pressure'] = True
        first = failure('a', 'oom-kill')
        self.assertEqual(first, failure('b', 'oom-kill'))
        self.assertNotEqual(first, failure('a', 'timeout'))
        self.assertNotEqual(failure('a', 'timeout'), failure('a', 'exit-code'))

    def test_unknown_or_inconsistent_exit_fields(self):
        from koios_sentinel.incidents import service_evidence
        for result, code, status in [('unknown', '1', '1'), ('timeout', '1', '1'),
                                     ('signal', '1', '9'), ('exit-code', '1', '999')]:
            facts = service_evidence(dict(Result=result, ExecMainCode=code, ExecMainStatus=status))
            self.assertEqual(list(facts), ['service_result'])
        self.assertEqual(service_evidence(dict(Result='exit-code', ExecMainCode='1', ExecMainStatus='42')),
                         dict(service_result='exit-code', main_exit_status=42))

    def test_recheck_preserves_original_without_extending_grouping(self):
        first = self.inc.record('printer', 'discovery', 'device')
        self.now += timedelta(minutes=9)
        self.facts['memory_pressure'] = True
        again = self.inc.recheck(first['id'])
        self.assertEqual(again['previous_values'], {'memory_pressure': False})
        self.assertEqual(again['incident_id'], first['id'])
        self.assertEqual(self.store.get(first['id']), first)
        self.assertNotIn('device', json.dumps(redacted(again)))
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM alerts').fetchone()[0], 1)
        self.now += timedelta(minutes=2)
        later = self.inc.record('printer', 'discovery', 'device')
        self.assertNotEqual(later['incident_id'], first['id'])

    def test_service_recheck_observes_without_restarting(self):
        first = self.inc.record('example.service', 'failed_service', service_fields={'Result':'timeout'})
        def runner(argv):
            self.assertEqual(argv[:4], ['/usr/bin/systemctl', '--user', 'show', 'example.service'])
            return dict(ok=True, text='LoadState=loaded\nActiveState=active')
        report = self.inc.recheck(first['id'], runner)
        self.assertEqual(report['previous_values']['service_state'], 'failed')
        self.assertEqual(report['evidence']['service_state'], 'active')
        self.assertNotIn('service_result', report['evidence'])
        self.store.set_setting('emergency_stop', True)
        with self.assertRaises(ValueError):
            self.inc.recheck(first['id'], lambda _: self.fail('unexpected check'))
