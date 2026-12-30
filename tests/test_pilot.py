from datetime import date, datetime
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from koios_sentinel.pilot import annotate, daily_context, pilot
from koios_sentinel.store import Store, redacted


class PilotTests(unittest.TestCase):
    def test_service_identity_and_scope(self):
        scope = [str(Path.home() / 'Downloads'), '/tmp', '/var/tmp']
        with patch.dict('os.environ', INVOCATION_ID='1'*32), patch.object(Path, 'read_text') as read:
            read.return_value = '0::/app/terminal.scope'
            self.assertIsNone(daily_context('clamscan', scope))
            read.return_value = '0::/app/koios-sentinel.service'
            self.assertIsNone(daily_context('custom', scope))
            self.assertIsNone(daily_context('clamscan', ['/tmp']))
            self.assertEqual(daily_context('clamscan', scope)[1], Path('/sys/fs/cgroup/app/koios-sentinel.service'))

    def test_attempts_midnight_retries_and_privacy(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = Store(root)
            (root / 'cpu.stat').write_text('usage_usec 2345\n')
            def save(identifier, stamp, invocation, status='completed', **extra):
                report = dict(schema_version=1, finished_at=stamp, id=identifier, started_at=datetime.fromisoformat(stamp).astimezone().isoformat(),
                              status=status, severity='info', event_type='scan', files_scanned=1,
                              files_discovered=1, skipped=[], errors=[], findings=[], duration_seconds=2,
                              signature=dict(age_hours=3, stale=False), scope=['private-name'], **extra)
                if invocation:
                    annotate(report, (invocation, root))
                store.save(report)
                return report
            save('manual', '2026-12-25T10:00', None)
            save('weekly', '2026-12-26T10:00', None, job='weekly_scan')
            save('failed', '2026-12-27T10:00', 'a', 'failed')
            save('paused', '2026-12-28T10:00', 'b', 'incomplete', deferred_reason='battery')
            save('first', '2026-12-29T23:59', 'c', 'failed')
            result = save('retry', '2026-12-30T00:01', 'c')
            summary = pilot(store, date(2026, 12, 30))
            self.assertEqual(summary['observed_days'], 1)
            self.assertIn('2026-12-30', summary['without_usable_scan'])
            attempts = summary['days']['2026-12-29'][0]
            self.assertEqual(len(attempts), 2)
            self.assertEqual(attempts[-1]['usage'], {'cpu_usec': 2345, 'memory_peak_bytes': None})
            self.assertNotIn('private-name', json.dumps(summary))
            self.assertNotIn('invocation', redacted(result))
