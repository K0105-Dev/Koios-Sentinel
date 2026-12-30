from contextlib import redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from koios_sentinel.__main__ import main
from koios_sentinel.scanner import scan, parse_output
from koios_sentinel.store import Store, redacted


class SentinelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.scope = self.root / 'scope'
        self.scope.mkdir()
        self.file = self.scope / 'private-client-name.txt'
        self.file.write_text('benign fixture')
        self.scanner = self.root / 'scanner'
        self.scanner.write_text('''#!/usr/bin/env python3
import sys
from pathlib import Path
if '--version' in sys.argv:
    print('ClamAV test/1/Mon Dec 28 22:25:39 2026')
else:
    listing = next(a.split('=', 1)[1] for a in sys.argv if a.startswith('--file-list='))
    for path in Path(listing).read_text().splitlines():
        print(path + ': OK')
''')
        self.scanner.chmod(0o700)

    def run_scan(self):
        return scan([str(self.scope)], str(self.scanner))

    def test_complete_and_private_export(self):
        report = self.run_scan()
        self.assertEqual(report['status'], 'completed')
        self.assertEqual(report['files_scanned'], 1)
        exported = json.dumps(redacted(report))
        self.assertNotIn('private-client', exported)
        self.assertNotIn(str(self.root), exported)
        self.assertNotIn('ClamAV test', exported)

    def test_unreadable_is_incomplete(self):
        original = Path.open
        def guarded(path, *args, **kwargs):
            if path == self.file:
                raise PermissionError('fixture permission denied')
            return original(path, *args, **kwargs)
        with patch.object(Path, 'open', guarded):
            report = self.run_scan()
        self.assertEqual(report['status'], 'incomplete')
        self.assertEqual(report['files_scanned'], 0)
        self.assertEqual(report['skipped'][0]['path'], str(self.file))

    def test_scanner_unavailable_is_failed(self):
        report = scan([str(self.scope)], str(self.root / 'missing'))
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(len(report['skipped']), 1)
        self.assertTrue(report['errors'])

    def test_symlinks_and_newline_names_are_skipped(self):
        (self.scope / 'loop').symlink_to(self.scope, target_is_directory=True)
        (self.scope / 'unsafe\nname').write_text('x')
        report = self.run_scan()
        self.assertEqual(report['status'], 'incomplete')
        self.assertEqual(len(report['skipped']), 2)

    def test_non_utf8_filename_is_reported_as_skipped(self):
        name = os.fsencode(self.scope) + b'/invalid-\xff'
        fd = os.open(name, os.O_WRONLY | os.O_CREAT, 0o600)
        os.close(fd)
        report = self.run_scan()
        self.assertEqual(report['status'], 'incomplete')
        self.assertEqual(report['skipped'][0]['reason'], 'unsupported filename encoding')

    def test_missing_scope_and_empty_folder(self):
        report = scan([str(self.root / 'missing')], str(self.scanner))
        self.assertEqual(report['status'], 'incomplete')
        self.file.unlink()
        report = self.run_scan()
        self.assertEqual(report['status'], 'completed')
        self.assertEqual(report['files_scanned'], 0)

    def test_output_detection_limit_and_missing(self):
        report = {'files_scanned': 0, 'findings': [], 'skipped': [], 'errors': []}
        parse_output(['/a: Test.Signature FOUND\n', '/b: Heuristics.Limits.Exceeded FOUND\n',
                      'WARNING: fixture\n'], ['/a', '/b', '/c'], report)
        self.assertEqual(report['files_scanned'], 1)
        self.assertEqual(len(report['findings']), 1)
        self.assertEqual(len(report['skipped']), 2)
        self.assertEqual(len(report['errors']), 1)

    def test_timeout_preserves_findings(self):
        self.scanner.write_text("""#!/usr/bin/env python3
import sys, time
from pathlib import Path
if '--version' in sys.argv:
    print('ClamAV test/1/Mon Dec 28 22:25:39 2026')
else:
    listing = next(a.split('=', 1)[1] for a in sys.argv if a.startswith('--file-list='))
    path = Path(listing).read_text().splitlines()[0]
    print(path + ': Test.Signature FOUND', flush=True)
    time.sleep(10)
""")
        report = scan([str(self.scope)], str(self.scanner), timeout=1)
        self.assertEqual(report['status'], 'incomplete')
        self.assertEqual(report['severity'], 'urgent')
        self.assertEqual(len(report['findings']), 1)
        self.assertIn('timed out', report['errors'][0])

    def test_nonzero_scanner_exit_and_unknown_signature_age(self):
        self.scanner.write_text("""#!/usr/bin/env python3
import sys
if '--version' in sys.argv:
    print('ClamAV unknown')
else:
    print('ERROR: engine could not load')
    sys.exit(2)
""")
        report = self.run_scan()
        self.assertEqual(report['status'], 'failed')
        self.assertIsNone(report['signature']['age_hours'])
        self.assertEqual(report['exit_code'], 2)

    def test_store_retention_and_stop(self):
        store = Store(self.root / 'state')
        report = self.run_scan()
        store.save(report)
        self.assertEqual(store.get(report['id']), report)
        store.set_setting('emergency_stop', True)
        self.assertTrue(Store(self.root / 'state').setting('emergency_stop'))
        old = dict(report, id='old', started_at='2000-01-01T00:00:00+00:00')
        store.save(old)
        self.assertEqual(store.prune(), 1)
        with store.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM reviews').fetchone()[0], 1)
        self.assertEqual(store.path.stat().st_mode & 0o777, 0o600)

    def test_cli_retry_stores_two_failures_and_stop_blocks(self):
        args = ['--state-dir', str(self.root / 'state')]
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = main(args + ['scan', str(self.scope), '--scanner', '/missing/scanner', '--retry'])
            self.assertEqual(code, 2)
            self.assertEqual(len(Store(self.root / 'state').reports()), 2)
            self.assertEqual(main(args + ['stop']), 0)
            self.assertEqual(main(args + ['scan', str(self.scope)]), 3)
            self.assertEqual(len(Store(self.root / 'state').reports()), 2)


if __name__ == '__main__':
    unittest.main()
