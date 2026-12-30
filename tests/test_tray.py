import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from koios_sentinel.dashboard import DashboardServer
from koios_sentinel.store import Store
from koios_sentinel.tray import dispatch


class TrayTests(unittest.TestCase):
    def test_controls_persist_without_other_authority(self):
        with tempfile.TemporaryDirectory() as folder, DashboardServer(Store(Path(folder)), 0) as server:
            dispatch(server, 'maintenance_on')
            dispatch(server, 'stop')
            dispatch(server, 'approve')
            self.assertEqual(dispatch(server, 'status'), dict(stopped=True, maintenance=True, alerts=0))
            self.assertTrue(Store(Path(folder)).setting('emergency_stop'))
            dispatch(server, 'maintenance_off')
            self.assertTrue(dispatch(server, 'status')['stopped'])
            dispatch(server, 'resume')
            self.assertEqual(len(server.policy.history()), 4)
            with patch('koios_sentinel.tray.webbrowser.open') as browser:
                dispatch(server, 'open')
                browser.assert_called_once_with(server.launch_url)

    def test_native_menu_actions(self):
        import shutil
        if not shutil.which('xvfb-run') or not Path('/usr/bin/python3').exists():
            self.skipTest('GTK acceptance requires Xvfb and system Python')
        program = """
import sys
sys.path.insert(0, 'src/koios_sentinel')
from tray_ui import build_menu
import json
sent = []
for paused in (False, True):
    menu = build_menu(dict(stopped=paused, maintenance=paused, alerts=2), sent.append)
    for item in menu.get_children():
        if item.get_sensitive():
            item.activate()
print(json.dumps(sent))
"""
        result = subprocess.run(['xvfb-run', '-a', '/usr/bin/python3', '-I', '-c', program],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ['open','maintenance_on','stop','open','maintenance_off','resume'])
