import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from koios_sentinel.events import new_report, finish_report
from koios_sentinel.policy import Policy
from koios_sentinel.quarantine import quarantine_preview, verify_detection
from koios_sentinel.store import Store


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.enterContext(patch.object(Path, 'home', return_value=self.home))
        self.store = Store(self.home / 'state')
        self.policy = Policy(self.store)
        self.path = self.home / 'Downloads' / 'sample'
        self.path.parent.mkdir()
        self.content = b'koios synthetic harmless fixture for local signature testing'
        self.path.write_bytes(self.content)
        self.path.chmod(0o600)
        report = new_report('scan', [str(self.path)], 'files')
        report['findings'] = [dict(path=str(self.path), signature='KoiosFixture.UNOFFICIAL')]
        self.store.save(finish_report(report))
        self.identifier = report['id']

    def preview(self):
        return quarantine_preview(self.store, self.identifier, 1)

    @unittest.skipUnless(Path('/usr/bin/clamscan').is_file(), 'requires ClamAV')
    def test_real_clamav_private_fixture_and_separate_decision(self):
        database = self.home / 'test.hdb'
        database.write_text(f'{hashlib.md5(self.content).hexdigest()}:{len(self.content)}:KoiosFixture\n')
        run = subprocess.run
        def fixture(argv, **kwargs):
            self.assertEqual(argv, ['/usr/bin/clamscan', '--stdout', '--no-summary', '-'])
            return run([argv[0], '--database=' + str(database), *argv[1:]], **kwargs)
        with patch('koios_sentinel.quarantine.subprocess.run', side_effect=fixture) as scans:
            action = self.preview()
            request = self.policy.request(action)
            self.assertEqual(request['level'], 'restricted')
            self.assertFalse(self.policy.preview(action)['executable'])
            result = self.policy.decide(request['id'], request['fingerprint'], True)
            self.assertEqual(result['state'], 'approved')
            self.assertEqual(scans.call_count, 2)
        self.assertEqual(self.path.read_bytes(), self.content)
        self.assertFalse(Path(action.parameters['destination']).exists())

    def test_replacement_invalidates_even_with_identical_content(self):
        with patch('koios_sentinel.quarantine.verify_detection'):
            request = self.policy.request(self.preview())
            other = self.home / 'other'
            other.write_bytes(self.content)
            other.chmod(0o600)
            other.replace(self.path)
            result = self.policy.decide(request['id'], request['fingerprint'], True)
            self.assertEqual(result['state'], 'invalidated')

    def test_stop_links_and_bad_indices_never_rescan(self):
        with patch('koios_sentinel.quarantine.verify_detection') as probe:
            for number in (0, 2, True):
                with self.assertRaises(ValueError):
                    quarantine_preview(self.store, self.identifier, number)
            self.policy.control('emergency_stop', True)
            with self.assertRaises(ValueError):
                self.preview()
            self.policy.control('emergency_stop', False)
            other = self.home / 'other'
            os.link(self.path, other)
            with self.assertRaises(ValueError):
                self.preview()
            self.path.unlink()
            self.path.symlink_to(other)
            with self.assertRaises(ValueError):
                self.preview()
            probe.assert_not_called()

    def test_swapped_parent_cannot_redirect_verification(self):
        from koios_sentinel.quarantine import open_target
        def swap(path):
            moved = self.home / 'moved'
            path.parent.rename(moved)
            path.parent.symlink_to(moved)
            return open_target(path)
        with patch('koios_sentinel.quarantine.open_target', side_effect=swap), \
                patch('koios_sentinel.quarantine.verify_detection') as probe:
            with self.assertRaises(OSError):
                self.preview()
            probe.assert_not_called()

    def test_changed_during_rescan_and_unconfirmed_results(self):
        with patch('koios_sentinel.quarantine.verify_detection', side_effect=lambda *_: self.path.write_text('changed')):
            with self.assertRaisesRegex(ValueError, 'changed during'):
                self.preview()
        for code, response in [(0, b'stdin: OK'), (1, b'stdin: Other FOUND'), (2, b'stdin: Test FOUND')]:
            with patch('koios_sentinel.quarantine.subprocess.run',
                       return_value=subprocess.CompletedProcess([], code, response, b'')):
                with self.assertRaises(ValueError):
                    verify_detection(self.content, 'Test')
