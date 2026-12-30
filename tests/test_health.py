import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from subprocess import CompletedProcess
from koios_sentinel.health import activity, collect, smart
from koios_sentinel.store import Store, redacted


class HealthTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = Store(self.root / 'state')
        self.h = self.root / 'class/hwmon/hwmon0'
        self.h.mkdir(parents=True)
        (self.h / 'name').write_text('private-chip')
        (self.h / 'temp1_crit').write_text('90000')
        self.b = self.root / 'class/power_supply/BAT0'
        self.b.mkdir(parents=True)
        (self.b / 'type').write_text('Battery')
        (self.b / 'charge_full_design').write_text('100')
        (self.b / 'charge_full').write_text('82')

    def sample(self, temp):
        (self.h / 'temp1_input').write_text(str(temp))
        with patch('koios_sentinel.health.applications', return_value=({'private-app': {}}, [])):
            return collect(self.store, self.root)

    def test_prior_window_and_local_only_sensor_identity(self):
        for t in (44000, 42000, 43000):
            self.sample(t)
        r = self.sample(90000)
        self.assertEqual(r['severity'], 'urgent')
        self.assertEqual(r['status'], 'incomplete')
        self.assertEqual(next(iter(r['readings']['temperature'].values()))['delta'], 47)
        self.assertEqual(r['readings']['battery']['BAT0']['capacity_vs_design_pct'], 82)
        self.assertNotIn('private', json.dumps(redacted(r)))
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM alerts').fetchone()[0], 1)

    def test_bad_readings_are_missing(self):
        (self.b / 'charge_full_design').write_text('0')
        r = self.sample('invalid')
        self.assertEqual(r['coverage']['checked'], 1)
        self.assertEqual(r['findings'], [])

    def test_smart_health_failure_bit_and_open_error(self):
        for status, expected in [(8, False), (2, None), (0, True)]:
            output = json.dumps({'smart_status': {'passed': status == 0}})
            with patch('koios_sentinel.health.subprocess.run', return_value=CompletedProcess([], status, output)):
                self.assertIs(smart('sda'), expected)

    def test_pid_reuse_and_counter_resets_excluded(self):
        before = {('1','a','app'): (0,2,1,3), ('2','b','other'): (1,1,1,1), ('3','c','reset'): (9,1,0,0)}
        after = {('1','a','app'): (1,2,4,7), ('2','d','other'): (2,1,1,1), ('3','c','reset'): (1,1,0,0)}
        result = activity(before, after, 1)
        self.assertEqual(list(result), ['app'])
        self.assertEqual(result['app']['write_bytes'], 4)
        self.assertEqual(result['app']['read_bytes'], 3)

    def test_missing_io_preserves_cpu_and_memory(self):
        key = ('1','a','app')
        row = activity({key: (1,2,None,None)}, {key: (4,3,None,None)}, 1)['app']
        self.assertIsNone(row['read_bytes'])
        self.assertGreater(row['cpu_pct'], 0)
        self.assertGreater(row['rss_bytes'], 0)
