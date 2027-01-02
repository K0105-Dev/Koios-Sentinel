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
            '/usr/bin/clamscan': None,
            '/usr/bin/dpkg-query': 'private\t1\tinstall ok installed\nother\t2\tdeinstall ok config-files',
            'apt': 'Listing...\nprivate/now 1 amd64 [installed,upgradable to: 2]\nother/now 3 all [installed,local]',
            'snap': 'Name Version Rev Tracking Publisher Notes\nsecret 2 14 stable pub -',
            'flatpak': 'personal\t1\tstable\tuser\tx86_64\tprivate-origin\tabcdef123456',
        }

    def run_inventory(self):
        def runner(argv, **kwargs):
            if argv[0] == '/usr/bin/snap':
                self.assertEqual(argv, ['/usr/bin/snap', 'refresh', '--list'])
                self.assertEqual(kwargs, dict(merge_errors=True))
                raw = self.outputs['offers']
            elif argv[0] == '/usr/bin/flatpak' and argv[1] in ('info', 'remote-info'):
                self.assertEqual(kwargs, dict(merge_errors=True, timeout=3))
                if argv[1] == 'remote-info':
                    self.assertTrue(self.store.setting('flatpak_checks', False))
                raw = self.outputs.get(argv[1])
            elif argv[0] == '/usr/bin/flatpak':
                self.assertEqual(argv[1], 'remote-ls')
                self.assertIn(argv[2], ('--user', '--system'))
                self.assertEqual(argv[3:], ['--updates', '--all', '--columns=application,arch,branch,origin,commit'])
                self.assertEqual(kwargs, dict(merge_errors=True))
                raw = self.outputs[argv[2]]
            elif argv[:2] == ['snap', 'changes']:
                self.assertEqual(argv, ['snap', 'changes', '--abs-time'])
                raw = self.outputs.get('history')
            else:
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

    def test_flatpak_remote_checks_are_optional_and_separate(self):
        self.assertEqual(self.run_inventory()['packages']['flatpak'][0]['state'], 'update_unknown')
        self.outputs['flatpak'] += '\n' + self.outputs['flatpak'].replace('user', 'system')
        self.store.set_setting('flatpak_checks', True)
        self.outputs['--user'] = 'personal\tx86_64\tstable\tprivate-origin\t123456abcdef'
        self.outputs['--system'] = ''
        report = self.run_inventory()
        user, system = report['packages']['flatpak']
        self.assertEqual(user['candidate_commit'], '123456abcdef')
        self.assertEqual(user['classification'], 'unclassified')
        self.assertEqual(system['state'], 'flatpak_no_offer')
        self.assertEqual(report['package_counts']['review_required'], 2)
        summary = redacted(report)
        self.assertEqual(summary['package_counts']['flatpak_no_offer'], 1)
        for private in ('personal', 'private-origin', '123456abcdef'):
            self.assertNotIn(private, json.dumps(summary))

    def test_offline_flatpak_matches_only_the_same_installation_and_origin(self):
        self.store.set_setting('flatpak_checks', True)
        self.outputs['--user'] = 'personal\tx86_64\tstable\tprivate-origin\t123456abcdef'
        self.run_inventory()
        self.store.set_setting('flatpak_checks', False)
        del self.outputs['--user']
        def outcome():
            return self.run_inventory()['offer_outcomes']['flatpak_user']['rows'][0]['state']
        self.assertEqual(outcome(), 'unchanged')
        updated = self.outputs['flatpak'].replace('abcdef123456', '123456abcdef')
        for other in (updated.replace('user','system'), updated.replace('private-origin','remote'),
                      updated.replace('stable','beta'), updated.replace('x86_64','aarch64')):
            self.outputs['flatpak'] = other
            self.assertEqual(outcome(), 'not_listed')
        self.outputs['flatpak'] = updated + '\n' + updated
        self.assertEqual(outcome(), 'unverified')
        self.outputs['flatpak'] = updated
        self.assertEqual(outcome(), 'prefix_match')

    def test_flatpak_full_commit_requires_matching_ref_and_local_evidence(self):
        self.store.set_setting('flatpak_checks', True)
        ref = 'runtime/personal/x86_64/stable'
        old = 'abcdef123456' + '0' * 52
        new = '123456abcdef' + '1' * 52
        self.outputs['--user'] = 'personal\tx86_64\tstable\tprivate-origin\t' + new[:12]
        self.outputs['info'] = f'{ref} private-origin {old}'
        self.outputs['remote-info'] = f'{ref} {new}'
        row = self.run_inventory()['packages']['flatpak'][0]
        self.assertEqual(row['candidate_commit'], new)
        self.store.set_setting('flatpak_checks', False)
        self.outputs['flatpak'] = self.outputs['flatpak'].replace(old[:12], new[:12])
        for evidence, expected in ((None, 'unverified'), (f'{ref} other {new}', 'unverified'),
                                   (f'app/personal/x86_64/stable private-origin {new}', 'unverified'),
                                   (f'{ref} private-origin {new[:-1]}2', 'different'),
                                   (f'{ref} private-origin {new}', 'matched')):
            self.outputs['info'] = evidence
            result = self.run_inventory()['offer_outcomes']['flatpak_user']['rows'][0]
            self.assertEqual(result['state'], expected)

    def test_flatpak_partial_or_ambiguous_results_stay_unknown(self):
        self.store.set_setting('flatpak_checks', True)
        offer = 'personal\tx86_64\tstable\tprivate-origin\t123456abcdef'
        for raw in (None, offer.replace('stable', 'beta'), offer.replace('private-origin', 'other'),
                    offer + '\n' + offer, offer + '\nwarning', offer[:-1]):
            with self.subTest(raw=raw):
                self.outputs['--user'] = raw
                report = self.run_inventory()
                self.assertEqual(report['packages']['flatpak'][0]['state'], 'update_unknown')
                self.assertIn('flatpak_offers_user', [s['path'] for s in report['skipped']])

    def test_snap_checks_are_opt_in_and_separate_from_apt(self):
        from koios_sentinel.inventory import review_summary
        self.assertNotIn('snap_offer_count', self.run_inventory())
        self.store.set_setting('snap_checks', True)
        self.outputs['offers'] = 'Name Version Rev Size Publisher Notes\nsecret 2 15 1MB pub -'
        report = self.run_inventory()
        row = report['packages']['snap'][0]
        self.assertEqual((row['candidate_revision'], row['classification']), ('15', 'unclassified'))
        self.assertEqual(report['package_counts']['review_required'], 2)
        self.assertEqual(review_summary(self.store)['offers'], 1)
        self.assertEqual(review_summary(self.store)['snap_offers'], 1)
        self.assertNotIn('secret', json.dumps(redacted(report)))
        self.outputs['offers'] = 'All snaps up to date.'
        report = self.run_inventory()
        self.assertEqual(report['snap_offer_count'], 0)
        self.assertEqual(redacted(report)['package_counts']['snap_no_offer'], 1)
        for raw in [None, '', 'Name Version Rev Size Publisher Notes\nsecret 2 15 1MB pub -\nbad',
                    'Name Version Rev Size Publisher Notes\nunknown 3 16 1MB pub -']:
            self.outputs['offers'] = raw
            report = self.run_inventory()
            self.assertNotIn('snap_offer_count', report)
            self.assertEqual(report['packages']['snap'][0]['state'], 'update_unknown')
            self.assertIn('snap_offers', [s['path'] for s in report['skipped']])

    def test_snap_history_flags_errors_and_discards_summaries(self):
        stamp = '2026-12-31T15:28:52-08:00'
        self.outputs['history'] = ('ID Status Spawn Ready Summary\n'
            f'369 Error {stamp} {stamp} Auto-refresh snap "private-tool"\n'
            f'370 Doing {stamp} - Refresh snap "another-tool"\n'
            f'371 Done {stamp} {stamp} Install /private/location\n')
        report = self.run_inventory()
        self.assertEqual([c['kind'] for c in report['snap_changes']],
                         ['Automatic refresh', 'Refresh', 'Other change'])
        self.assertIsNone(report['snap_changes'][1]['ready'])
        self.assertIn('snap_error', [f['kind'] for f in report['findings']])
        self.assertNotIn('private-tool', json.dumps(report))
        self.assertNotIn('/private/location', json.dumps(report))
        self.assertNotIn('snap_changes', redacted(report))
        self.outputs['history'] += 'bad row'
        report = self.run_inventory()
        self.assertNotIn('snap_changes', report)
        self.assertIn('snap_changes', [s['path'] for s in report['skipped']])

    def test_bad_rows_do_not_silently_truncate_coverage(self):
        self.outputs['apt'] += '\nmalformed'
        self.outputs.update(snap=None, flatpak=None)
        self.outputs['/usr/bin/dpkg-query'] = None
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

    def test_incomplete_states_are_local_and_distinct_from_residual_config(self):
        self.outputs['/usr/bin/dpkg-query'] += (
            '\npartial:amd64\t2\tinstall ok unpacked\nbroken\t1\thold reinstreq installed'
            '\nwaiting\t3\tinstall ok triggers-awaited\nheld\t4\thold ok installed')
        report = self.run_inventory()
        issues = report['dpkg_issues']
        self.assertEqual([i['name'] for i in issues], ['partial:amd64', 'broken', 'waiting'])
        self.assertTrue(issues[1]['reinstall_required'])
        self.assertNotIn('partial:amd64', json.dumps(redacted(report)))
        self.assertIn('package_state', [f['kind'] for f in report['findings']])

    def test_bad_dpkg_data_never_implies_complete_configuration(self):
        for raw in [None, '', 'app\t1\tinstall ok unexpected', 'short']:
            self.outputs['/usr/bin/dpkg-query'] = raw
            report = self.run_inventory()
            self.assertIsNone(report['dpkg_issues'])
            self.assertIn('dpkg', [gap['path'] for gap in report['skipped']])

    def test_stale_definitions_and_unknown_age(self):
        self.outputs['/usr/bin/clamscan'] = 'ClamAV 1.4.7/123/Tue Jan 02 00:00:00 2024'
        report = self.run_inventory()
        self.assertTrue(report['definitions']['stale'])
        self.assertIn('stale_definitions', [f['kind'] for f in report['findings']])
        self.assertNotIn('ClamAV', json.dumps(redacted(report)))
        self.outputs['/usr/bin/clamscan'] = 'ClamAV 1.4.7/123/invalid'
        report = self.run_inventory()
        self.assertIsNone(report['definitions']['stale'])
        self.assertIn('clamav', [gap['path'] for gap in report['skipped']])

    def test_review_summary_tracks_offers_across_coverage_gaps(self):
        from koios_sentinel.inventory import review_summary
        self.assertIsNone(review_summary(self.store))
        first = self.run_inventory()
        self.assertNotIn('offer_comparison', first)
        self.assertEqual(review_summary(self.store)['offers'], 1)
        apt = self.outputs['apt']
        self.outputs['apt'] = None
        self.run_inventory()
        self.assertIsNone(review_summary(self.store)['offers'])
        self.outputs['apt'] = apt
        repeat = self.run_inventory()
        self.assertEqual(repeat['offer_comparison'], dict(previous=first['started_at'], changed=0))
        self.outputs['apt'] = apt.replace('to: 2', 'to: 3') + '\nnew/now 1 amd64 [installed,upgradable to: 4]'
        changed = self.run_inventory()
        summary = review_summary(self.store)
        self.assertEqual((summary['offers'], summary['changed']), (2, 2))
        self.assertNotIn('private', json.dumps(summary))
        self.assertNotIn('offer_comparison', redacted(changed))
        self.assertTrue(changed['packages']['apt'][0]['changed_offer'])

    def test_offline_inventory_verifies_previous_snap_revision(self):
        self.store.set_setting('snap_checks', True)
        self.outputs['offers'] = 'Name Version Rev Size Publisher Notes\nsecret 2 15 1MB pub -'
        first = self.run_inventory()
        self.assertNotIn('offer_outcomes', first)
        self.store.set_setting('snap_checks', False)
        self.outputs['apt'] = None
        old = self.run_inventory()['offer_outcomes']
        self.assertNotIn('apt', old)
        self.assertEqual(old['snap']['rows'][0]['state'], 'unchanged')
        self.outputs['snap'] = self.outputs['snap'].replace('2 14', '2 15')
        report = self.run_inventory()
        group = report['offer_outcomes']['snap']
        self.assertEqual(group['previous'], first['started_at'])
        self.assertEqual(group['rows'][0]['state'], 'matched')
        self.assertNotIn('offer_outcomes', redacted(report))
        self.assertNotIn('secret', json.dumps(redacted(report)))
        self.outputs['snap'] = self.outputs['snap'].replace('2 15', '2 16')
        self.assertEqual(self.run_inventory()['offer_outcomes']['snap']['rows'][0]['state'], 'different')
        self.store.set_setting('snap_checks', True)
        self.outputs['offers'] = 'All snaps up to date.'
        self.run_inventory()
        self.assertNotIn('offer_outcomes', self.run_inventory())

    def test_apt_offer_outcomes_require_unique_architecture_match(self):
        from koios_sentinel.inventory import offer_outcomes
        prior = dict(name='editor', architecture='amd64', version='1', candidate='2', state='review_required')
        match = dict(name='editor', architecture='amd64', version='2')
        other = dict(match, architecture='i386')
        for installed, state in [([match, other], 'matched'), ([other], 'not_listed'),
                                 ([match, match], 'ambiguous'), ([dict(match, version='3')], 'different')]:
            self.assertEqual(offer_outcomes([prior], installed)[0]['state'], state)
        self.run_inventory()
        self.outputs['apt'] = 'Listing...\nprivate/now 2 amd64 [installed]'
        self.assertEqual(self.run_inventory()['offer_outcomes']['apt']['rows'][0]['state'], 'matched')
