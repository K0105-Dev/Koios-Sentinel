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
