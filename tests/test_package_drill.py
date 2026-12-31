from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from koios_sentinel.package_drill import Journal, Store, PAYLOAD, inspect, package_action, run


class PackageRecoveryTests(unittest.TestCase):
    def test_changed_archive_invalidates_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = Journal(Store(Path(directory)))
            archives = {'1': 'first', '2': 'second'}
            request = journal.policy.request(package_action(archives))
            journal.policy.decide(request['id'], request['fingerprint'], True)
            with self.assertRaises(ValueError):
                journal.claim_drill(request['id'], archives=archives | {'2': 'changed'})
            with self.assertRaises(ValueError):
                journal.claim_drill(request['id'])
            journal.claim_drill(request['id'], archives=archives)
            with self.assertRaises(ValueError):
                journal.claim_drill(request['id'], archives=archives)

    def test_database_and_payload_must_agree(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            payload = work / 'root' / PAYLOAD
            payload.parent.mkdir(parents=True)
            payload.write_bytes(b'2')
            with patch('koios_sentinel.package_drill.run', return_value='install ok installed 1'):
                self.assertEqual(inspect(work), 'unknown')
                payload.write_bytes(b'1')
                self.assertEqual(inspect(work), '1')

    def test_no_host_fallback_when_sandbox_missing(self):
        with patch('koios_sentinel.package_drill.subprocess.run', side_effect=FileNotFoundError) as execute:
            with self.assertRaises(FileNotFoundError):
                run(Path('/fixture'), 'dpkg', '--version')
            execute.assert_called_once()
            command = execute.call_args.args[0]
            self.assertEqual(command[:2], ['/usr/bin/bwrap', '--unshare-all'])
            self.assertNotIn('/etc', command)

    def test_matching_file_without_configuration_is_not_restored(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            payload = work / 'root' / PAYLOAD
            payload.parent.mkdir(parents=True)
            payload.write_bytes(b'1')
            with patch('koios_sentinel.package_drill.run', return_value='install ok unpacked 1'):
                self.assertEqual(inspect(work), 'unpacked-1')
                payload.unlink()
                self.assertEqual(inspect(work), 'unknown')

    def test_consent_is_bound_to_package_state_and_stage(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = Journal(Store(Path(directory)))
            archives = {'1': 'first', '2': 'second'}
            request = journal.policy.request(package_action(archives, unpack=True))
            journal.policy.decide(request['id'], request['fingerprint'], True)
            with self.assertRaises(ValueError):
                journal.claim_drill(request['id'], archives=archives)
            with self.assertRaises(ValueError):
                journal.claim_drill(request['id'], archives=archives, previous='unpacked-1', unpack=True)
            journal.claim_drill(request['id'], archives=archives, previous='1', unpack=True)
