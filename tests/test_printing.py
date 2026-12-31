import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from koios_sentinel.incidents import Incidents
from koios_sentinel.printing import queue_status
from koios_sentinel.store import Store, redacted


class PrintingTests(unittest.TestCase):
    def check_queue(self, output, error=b'', code=0, alias='Office'):
        def run(argv, **kwargs):
            self.assertEqual(argv, ['/usr/bin/lpstat', '-h', '/run/cups/cups.sock', '-a'])
            self.assertEqual(kwargs['env'], {'LC_ALL': 'C'})
            kwargs['stdout'].write(output)
            kwargs['stderr'].write(error)
            return subprocess.CompletedProcess(argv, code)
        with patch('koios_sentinel.printing.subprocess.run', run):
            return queue_status(alias)

    def test_queue_states_and_literal_alias(self):
        rows = (b'office accepting requests since Tuesday\n'
                b'other not accepting requests since Monday -\n\tprivate message\n')
        self.assertEqual(self.check_queue(rows), 'accepting_jobs')
        self.assertEqual(self.check_queue(rows, alias='other'), 'rejecting_jobs')
        self.assertEqual(self.check_queue(rows, alias='-h remote'), 'no_matching_queue')
        self.assertEqual(self.check_queue(b'', b'lpstat: No destinations added.\n', 1), 'no_configured_queues')

    def test_missing_ambiguous_and_unrecognized_results(self):
        self.assertIsNone(self.check_queue(b'', b'connection failed', 1))
        self.assertIsNone(self.check_queue(b'malformed'))
        self.assertIsNone(self.check_queue(b'office accepting requests since Tuesday\n'*2))
        self.assertIsNone(self.check_queue(b'x'*65537))
        with patch('koios_sentinel.printing.subprocess.run', side_effect=subprocess.TimeoutExpired('lpstat', 5)):
            self.assertIsNone(queue_status('Office'))

    def test_recheck_records_transition_without_claiming_print_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp))
            incidents = Incidents(store, lambda: dict(network='link_up', memory_pressure=False))
            with patch('koios_sentinel.incidents.queue_status', side_effect=['rejecting_jobs', 'accepting_jobs']):
                first = incidents.record('Printing', 'discovery', 'private-queue')
                second = incidents.recheck(first['id'])
            self.assertEqual(second['previous_values']['print_queue'], 'rejecting_jobs')
            self.assertEqual(second['evidence']['print_queue'], 'accepting_jobs')
            self.assertNotIn('private-queue', json.dumps(redacted(second)))
            self.assertIn('No job was submitted', str(second['limitations']))
            with store.connect() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM alerts').fetchone()[0], 1)
