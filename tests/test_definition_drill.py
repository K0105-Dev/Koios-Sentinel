from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from koios_sentinel.definition_drill import manifest, verify
from koios_sentinel.updates import updater_unit


class DefinitionRecoveryTests(unittest.TestCase):
    def test_manifest_requires_real_files_and_complete_pair(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'daily.cld').write_bytes(b'daily')
            with self.assertRaises(ValueError):
                manifest(root)
            (root / 'main.cvd').symlink_to('daily.cld')
            with self.assertRaises(ValueError):
                manifest(root)

    @patch('koios_sentinel.definition_drill.subprocess.run')
    def test_refuse_changed_backup_and_unrelated_detection(self, run):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            active = root / 'active'
            active.mkdir()
            for name in ('daily.cld', 'main.cvd'):
                (active / name).write_bytes(b'fixture')
            expected = manifest(active)
            run.return_value.returncode = 1
            run.return_value.stderr = b''
            run.return_value.stdout = b'sample: Other FOUND'
            with self.assertRaises(ValueError):
                verify(root, expected, True)
            (active / 'daily.cld').write_bytes(b'changed')
            with self.assertRaises(ValueError):
                verify(root, expected, False)
            run.assert_called_once()

    def test_job_result_requires_completed_run(self):
        fields = 'LoadState=loaded\nActiveState=inactive\nResult=success'
        def check():
            return updater_unit('clamav-freshclam-once.service', lambda argv: dict(ok=True, text=fields))
        self.assertNotIn('result', check())
        fields += '\nExecMainExitTimestamp=Thu 2026-12-31 00:36:07 PST'
        self.assertEqual(check()['result'], 'success')
        fields = fields.replace('inactive', 'activating')
        self.assertNotIn('result', check())
