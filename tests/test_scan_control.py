import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from koios_sentinel import launcher, scan_control


class DesktopTests(unittest.TestCase):
    def test_reopen_uses_live_session(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, XDG_RUNTIME_DIR=tmp, INVOCATION_ID='test'):
            server = SimpleNamespace(launch_url='http://127.0.0.1:8765/#token=fixture')
            with patch.object(launcher.subprocess, 'run'), patch.object(launcher.webbrowser, 'open') as browser:
                with launcher.listener(server):
                    self.assertEqual(launcher.launch(), 0)
                    self.assertEqual(launcher.launch(), 0)
                    self.assertEqual(browser.call_count, 2)
                    browser.assert_called_with(server.launch_url)
                self.assertFalse(Path(launcher.address()).exists())

    def test_fixed_task_and_schedule_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            units = home / '.config/systemd/user'
            units.mkdir(parents=True)
            for name in (scan_control.SERVICE, scan_control.TIMER):
                (units / name).touch()
            run = Mock()
            def control(action):
                return scan_control.linux(action, home, run)
            self.assertEqual(control('status')['frequency'], 'daily')
            control('start')
            self.assertEqual(run.call_args.args[0][-3:], ['start','--no-block','koios-sentinel.service'])
            control('weekly')
            self.assertEqual(control('status')['frequency'], 'weekly')
            run.side_effect = [None, subprocess.CalledProcessError(1, 'restart'), None, None]
            with self.assertRaises(subprocess.CalledProcessError):
                control('twice_daily')
            self.assertEqual(control('status')['frequency'], 'weekly')
            path = next(units.glob('*.d/*.conf'))
            path.write_text('custom')
            with self.assertRaises(ValueError):
                control('daily')
            self.assertEqual(path.read_text(), 'custom')
