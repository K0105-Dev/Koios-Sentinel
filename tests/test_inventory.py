from pathlib import Path
import json
import tempfile
import unittest
from koios_sentinel.inventory import collect
from koios_sentinel.store import Store, redacted


class InventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Store(Path(temp.name))
        self.marker = Path(temp.name) / 'reboot'
        self.outputs = {
            'apt': 'Listing...\nprivate/now 1 amd64 [installed,upgradable to: 2]\nother/now 3 all [installed,local]',
            'snap': 'Name Version Rev Tracking Publisher Notes\nsecret 2 14 stable pub -',
            'flatpak': 'personal\t1\tstable\tuser',
        }

    def run_inventory(self):
        def runner(argv):
            raw = self.outputs[argv[0]]
            return dict(ok=raw is not None, text=raw)
        return collect(self.store, runner, self.marker)

    def test_local_evidence_and_count_only_queue(self):
        self.marker.touch()
        r = self.run_inventory()
        self.assertEqual(r['restart'], 'requested')
        self.assertEqual(r['packages']['apt'][0]['classification'], 'unclassified')
        self.assertEqual(r['status'], 'incomplete')
        summary = redacted(r)
        self.assertEqual(summary['package_counts'], dict(installed=4, review_required=1,
            updater_unverified=1, update_unknown=2, no_cached_offer=0))
        for name in ('private', 'secret', 'personal'):
            self.assertNotIn(name, json.dumps(summary))
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT state FROM reviews').fetchone()[0], 'pending')

    def test_bad_rows_do_not_silently_truncate_coverage(self):
        self.outputs['apt'] += '\nmalformed'
        self.outputs.update(snap=None, flatpak=None)
        r = self.run_inventory()
        self.assertEqual(r['status'], 'failed')
        self.assertEqual(r['packages'], {})
        self.assertEqual(r['restart'], 'unknown')

    def test_stop_and_maintenance_prevent_collection(self):
        for key in ('emergency_stop', 'maintenance_mode'):
            self.store.set_setting(key, True)
            with self.assertRaises(InterruptedError):
                collect(self.store, lambda argv: self.fail('unexpected command'))
            self.store.set_setting(key, False)
        self.assertEqual(self.store.reports(), [])
