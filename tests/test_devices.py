from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from koios_sentinel.store import Store
from koios_sentinel.devices import devices, snapshot, unique_fields
from koios_sentinel.scanner import utcnow


class DeviceTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Store(Path(tmp.name) / 'a')
        self.target = Store(Path(tmp.name) / 'b')
        self.source.set_setting('emergency_stop', True)
        with self.source.connect() as db:
            for i in range(103):
                Store.insert_report(db, dict(id=f'private-report-{i}', started_at=utcnow(),
                    status='incomplete', severity='warning', event_type='scan',
                    scope=['/private-client'], signature='secret'))
            db.execute("UPDATE reviews SET state='reviewed' WHERE report_id='private-report-0'")
        self.item = snapshot(self.source, 'Laptop-A')

    def test_only_status_crosses_devices(self):
        self.assertEqual(set(self.item), {'schema','alias','checked_at','last_scan','scan_status',
                                        'emergency_stop','maintenance_mode','outstanding'})
        self.assertEqual(self.item['outstanding'], 102)
        self.assertEqual(self.item['scan_status'], 'incomplete')
        for secret in ('private', 'secret'):
            self.assertNotIn(secret, json.dumps(self.item))
        devices(self.target, incoming=self.item)
        self.assertEqual(devices(Store(self.target.directory)), [self.item])
        self.assertFalse(self.target.setting('emergency_stop', False))
        self.assertEqual(self.target.reports(), [])
        self.assertEqual(devices(self.target, forget='laptop-a'), [])
        self.assertTrue(self.source.setting('emergency_stop'))

    def test_windows_stop_uses_worker_marker(self):
        self.assertFalse(snapshot(self.source, 'Win', self.source.directory)['emergency_stop'])
        (self.source.directory / 'stopped').touch()
        self.assertTrue(snapshot(self.source, 'Win', self.source.directory)['emergency_stop'])

    def test_reject_invalid_or_stale_data(self):
        with self.assertRaises(ValueError):
            json.loads('{"alias":"a","alias":"b"}', object_pairs_hook=unique_fields)
        for delta in (-31, 1):
            with self.assertRaises(ValueError):
                devices(self.target, incoming=dict(self.item, checked_at=(
                    datetime.now(timezone.utc)+timedelta(days=delta)).isoformat()))
        for patch in [dict(action='resume'), dict(alias='../x'), dict(checked_at='today'),
                      dict(scan_status='clean'), dict(last_scan=None), dict(emergency_stop=1),
                      dict(outstanding=True), dict(outstanding=-1)]:
            with self.assertRaises(ValueError):
                devices(self.target, incoming=self.item | patch)
        self.assertEqual(devices(self.target), [])
        devices(self.target, incoming=self.item)
        with self.assertRaises(ValueError):
            devices(self.target, incoming=dict(self.item, alias='laptop-a'))
        later = snapshot(self.source, 'Laptop-A')
        self.assertEqual(devices(self.target, incoming=later), [later])
