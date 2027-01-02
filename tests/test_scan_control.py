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
            def observed(calendar):
                return SimpleNamespace(stdout=(
                    'Unit=koios-sentinel.service\nActiveState=active\nUnitFileState=enabled\n'
                    'Persistent=yes\nNeedDaemonReload=no\n'
                    f'TimersCalendar={{ OnCalendar={calendar} ; next_elapse=tomorrow }}\n'))
            daily = observed('*-*-* 00:00:00')
            weekly = observed('Mon *-*-* 00:00:00')
            run = Mock(return_value=daily)
            def control(action):
                return scan_control.linux(action, home, run)
            self.assertEqual(control('status')['frequency'], 'daily')
            with self.assertRaisesRegex(ValueError, 'missing'):
                control('start')
            manual = units / scan_control.MANUAL
            manual.touch()
            control('start')
            manual.unlink()
            self.assertEqual(run.call_args.args[0][-3:], ['start','--no-block','koios-sentinel-manual.service'])
            run.side_effect = [daily, None, None, weekly]
            control('weekly')
            run.side_effect = None
            run.return_value = weekly
            self.assertEqual(control('status')['frequency'], 'weekly')
            run.side_effect = [weekly, None, subprocess.CalledProcessError(1, 'restart'), None, None]
            with self.assertRaises(subprocess.CalledProcessError):
                control('twice_daily')
            run.side_effect = None
            self.assertEqual(control('status')['frequency'], 'weekly')
            run.side_effect = [weekly, None, None, daily, None, None]
            with self.assertRaisesRegex(ValueError, 'Effective schedule'):
                control('twice_daily')
            run.side_effect = None
            path = next(units.glob('*.d/*.conf'))
            self.assertEqual(path.read_text(), scan_control.config('weekly'))
            for change, state in [
                    (weekly.stdout.replace('=active','=inactive'), 'inactive'),
                    (weekly.stdout.replace('=enabled','=disabled'), 'not_enabled'),
                    (weekly.stdout.replace('=no','=yes'), 'unverified'),
                    (weekly.stdout + 'TimersMonotonic=OnBootSec=10s', 'custom'),
                    (weekly.stdout + 'TimersCalendar=extra', 'custom')]:
                run.return_value = SimpleNamespace(stdout=change)
                self.assertEqual(control('status')['timer_state'], state)
                self.assertEqual(control('status')['options'], [])
                with self.assertRaises(ValueError):
                    control('daily')
                self.assertEqual(path.read_text(), scan_control.config('weekly'))
            run.return_value = weekly
            path.write_text('custom')
            with self.assertRaises(ValueError):
                control('daily')
            self.assertEqual(path.read_text(), 'custom')
