import json
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timezone
from koios_sentinel.defender import ingest
from koios_sentinel.review import ReviewQueue
from koios_sentinel.store import Store


class DefenderTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = Store(self.root / 'state')
        stamp = datetime.now(timezone.utc).isoformat()
        self.event = dict(id='a'*32, schema_version=2, event_type='defender', scope=['private-client'],
                          started_at=stamp, finished_at=stamp, signature_age_hours=None,
                          status='incomplete', severity='urgent', attempt=1, exit_code=2,
                          coverage=dict(unit='checks', checked=0, discovered=1), errors=[],
                          skipped=[dict(path='private-client', reason='Defender outcome ambiguous')],
                          findings=[dict(kind='review_required', summary='Defender requires review. A detection or scan error is possible.')])
        self.path = self.root / (self.event['id'] + '.json')

    def test_private_evidence_alert_and_immutable_import(self):
        self.path.write_text(json.dumps(self.event))
        self.assertEqual(ingest(self.store, self.root)['imported'], 1)
        self.assertEqual(ingest(self.store, self.root)['duplicates'], 1)
        self.event['attempt'] = 2
        self.path.write_text(json.dumps(self.event))
        self.assertEqual(ingest(self.store, self.root)['rejected'], 1)
        self.assertEqual(self.store.get(self.event['id'])['attempt'], 1)
        queue = ReviewQueue(self.store)
        self.assertEqual(len(queue.items()), 1)
        self.assertNotIn('private-client', json.dumps(queue.export(self.event['id'])))
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM alerts').fetchone()[0], 1)

    def test_invalid_or_contradictory_reports_never_enter_queue(self):
        for change in [dict(id='b'*32), dict(status='completed'), dict(severity='info'),
                       dict(scope=[]), dict(coverage={}), dict(extra='unexpected'),
                       dict(signature_age_hours=True), dict(signature_age_hours=-1), dict(signature_age_hours=float("nan")),
                       dict(signature_age_hours=float("inf")), dict(exit_code=True), dict(started_at='invalid')]:
            self.path.write_text(json.dumps(self.event | change))
            self.assertEqual(ingest(self.store, self.root)['rejected'], 1)
        self.path.write_bytes(b'x'*65537)
        self.assertEqual(ingest(self.store, self.root)['rejected'], 1)
        self.assertEqual(self.store.reports(), [])
