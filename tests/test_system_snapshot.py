import json
from pathlib import Path
import tempfile
import unittest
from koios_sentinel.store import Store, redacted
from koios_sentinel.system_snapshot import LinuxCollector, SystemReview


class SystemSnapshotTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.outputs = {
            'apt': 'Listing...\nprivate-package/stable 2 amd64 [upgradable from: 1]\n',
            'nft': json.dumps({'nftables': [{'rule': {'expr': [{'counter': {'packets': 1, 'bytes': 50}}]}}]}),
            'lsblk': json.dumps({'blockdevices': [{'name': '/dev/private', 'type': 'crypt', 'children': [{'name': '/dev/root', 'type': 'lvm', 'mountpoints': ['/']}]}]}),
            'group': 'sudo:x:27:secret-admin\n',
            'passwd': 'root:x:0:0:secret gecos:/root:/bin/sh\nprimary-admin:x:1000:27::/home/private:/bin/sh\n',
            'systemctl': 'fixture.service enabled enabled\n',
        }
        self.collector = LinuxCollector(self.run_command, self.root, self.root / 'system-autostart')
        self.store = Store(self.root / 'state')
        self.review = SystemReview(self.store, self.collector)

    def run_command(self, argv):
        key = argv[1] if argv[0] == 'getent' else argv[0]
        output = self.outputs[key]
        return {'ok': output is not None, 'text': output or '', 'reason': 'Fixture permission denied'}

    def baseline(self):
        baseline = self.review.capture()
        return self.review.accept(baseline['id'], baseline['fingerprint'], accept_missing=True)

    def test_partial_scope_and_primary_admin_membership(self):
        report = self.review.collect()
        self.assertEqual(report['status'], 'incomplete')
        self.assertEqual(report['coverage']['checked'], 5)
        obs = report['observations']
        self.assertTrue(all(v['status'] == 'partial' for v in obs.values()))
        self.assertEqual(obs['administrators']['data']['groups']['sudo'], ['primary-admin', 'secret-admin'])
        self.assertTrue(obs['encryption']['data']['roots'][0]['encrypted_mapping_detected'])

    def test_unknown_is_not_disabled_or_clean(self):
        self.outputs.update(nft=None, lsblk='{}', apt='unexpected output')
        report = self.collector.collect()
        self.assertEqual(report['observations']['firewall']['status'], 'unavailable')
        self.assertEqual(report['observations']['encryption']['status'], 'unavailable')
        self.assertIsNone(report['observations']['updates']['data']['updates'])
        self.assertEqual(report['status'], 'incomplete')

    def test_baseline_requires_acknowledgement_and_fresh_exact_evidence(self):
        baseline = self.review.capture()
        with self.assertRaisesRegex(ValueError, 'Accept this baseline'):
            self.review.check(baseline['id'])
        with self.assertRaisesRegex(ValueError, 'explicit'):
            self.review.accept(baseline['id'], baseline['fingerprint'])
        with self.assertRaisesRegex(ValueError, 'changed or expired'):
            self.review.accept(baseline['id'], 'incorrect', True)
        self.outputs['group'] += 'wheel:x:28:another-admin\n'
        with self.assertRaisesRegex(ValueError, 'changed since capture'):
            self.review.accept(baseline['id'], baseline['fingerprint'], True)

    def test_expiry_consistency_and_no_reuse(self):
        baseline = self.baseline()
        with self.assertRaisesRegex(ValueError, 'already accepted'):
            self.review.accept(baseline['id'], baseline['fingerprint'], True)
        draft = self.review.capture()
        with self.store.connect() as db:
            db.execute("UPDATE system_baselines SET expires_at='2000-01-01' WHERE id=?", (draft['id'],))
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.review.accept(draft['id'], draft['fingerprint'], True)
        with self.store.connect() as db:
            db.execute("UPDATE system_baselines SET body='{}' WHERE id=?", (draft['id'],))
        with self.assertRaisesRegex(ValueError, 'consistency'):
            self.review.get(draft['id'])

    def test_drift_queued_and_private_values_redacted(self):
        baseline = self.baseline()
        self.outputs['group'] += 'wheel:x:28:new-private-admin\n'
        report = self.review.check(baseline['id'])
        self.assertEqual(report['changed_checks'], ['administrators'])
        self.assertEqual(report['findings'][0]['kind'], 'configuration_drift')
        exported = json.dumps(redacted(report))
        for secret in ['private', 'secret-admin', '/dev/', 'sha256', 'fixture.service']:
            self.assertNotIn(secret, exported)
        self.assertTrue(redacted(report)['checks_summary']['administrators']['changed'])
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT state FROM reviews WHERE report_id=?', (report['id'],)).fetchone()[0], 'pending')

    def test_unavailable_subcheck_never_claims_deletion(self):
        baseline = self.baseline()
        self.outputs['systemctl'] = 'unrecognized line'
        self.outputs['apt'] = 'unrecognized line'
        report = self.review.check(baseline['id'])
        self.assertEqual(report['changed_checks'], [])
        self.assertIsNone(report['observations']['startup']['data']['system_units'])
        self.assertEqual(report['status'], 'incomplete')

    def test_new_evidence_is_distinct_from_drift(self):
        self.outputs['nft'] = None
        baseline = self.baseline()
        self.outputs['nft'] = '{"nftables": []}'
        report = self.review.check(baseline['id'])
        self.assertEqual(report['findings'][0]['kind'], 'new_evidence')
        self.assertEqual(report['changed_checks'], ['firewall'])

    def test_runtime_counters_do_not_cause_drift(self):
        baseline = self.baseline()
        self.outputs['nft'] = self.outputs['nft'].replace('50', '9999')
        self.assertEqual(self.review.check(baseline['id'])['findings'], [])

    def test_autostart_content_change_and_unreadable_entry(self):
        directory = self.root / 'autostart'
        directory.mkdir()
        entry = directory / 'fixture.desktop'
        entry.write_text('initial')
        baseline = self.baseline()
        entry.write_text('changed')
        self.assertEqual(self.review.check(baseline['id'])['changed_checks'], ['startup'])
        entry.unlink()
        entry.symlink_to(directory / 'missing')
        report = self.review.check(baseline['id'])
        self.assertEqual(report['changed_checks'], [])
        self.assertIsNone(report['observations']['startup']['data']['autostart_entries'])

    def test_no_evidence_baseline_rejected(self):
        # Startup directories are visible evidence; make the collector explicitly unavailable too.
        from koios_sentinel.system_snapshot import unavailable, CHECKS
        for name in CHECKS:
            setattr(self.collector, name, lambda: unavailable('Fixture unavailable'))
        self.assertEqual(self.collector.collect()['status'], 'failed')
        baseline = self.review.capture()
        with self.assertRaisesRegex(ValueError, 'no collected evidence'):
            self.review.accept(baseline['id'], baseline['fingerprint'], True)


if __name__ == '__main__':
    unittest.main()
