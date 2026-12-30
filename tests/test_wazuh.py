from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from koios_sentinel.store import Store, redacted
from koios_sentinel.wazuh import Wazuh


def alert(kind='rootcheck'):
    item = {'timestamp': '2026-12-30T10:00:00+00:00', 'id': 'fixture.1',
            'agent': {'id': '001', 'name': 'private-host', 'ip': '192.0.2.5'},
            'rule': {'id': '510', 'level': 7, 'description': 'Fixture anomaly requires review', 'groups': ['ossec', kind]},
            'full_log': 'private-raw-evidence', 'location': kind}
    if kind == 'syscheck':
        item['syscheck'] = {'path': '/private/customer/settings', 'event': 'modified', 'sha256_after': 'private-digest'}
    return item


class WazuhTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / 'state')
        self.adapter = Wazuh(self.store)
        self.source = self.root / 'alerts.json'

    def write(self, *items):
        self.source.write_text(''.join(json.dumps(item) + '\n' for item in items))

    def test_rootcheck_preserved_but_no_confirmed_compromise_claim(self):
        item = alert()
        self.write(item)
        report = self.adapter.ingest(self.source)
        self.assertEqual(report['severity'], 'urgent')
        self.assertEqual(report['status'], 'completed')
        self.assertEqual(report['findings'][0]['evidence'], item)
        self.assertEqual(report['findings'][0]['next_step'], 'review_in_trusted_environment')
        self.assertEqual(self.store.held_reports()[0]['report']['id'], report['id'])
        self.assertIn('do not prove compromise', report['limitations'][1])

    def test_fim_alert_and_unrelated_alert(self):
        self.write(alert('syscheck'), alert('authentication'))
        report = self.adapter.ingest(self.source)
        self.assertEqual(report['coverage']['checked'], 2)
        self.assertEqual(report['integrity_alert_count'], 1)
        self.assertEqual(report['ignored_count'], 1)
        self.assertEqual(report['severity'], 'warning')
        self.assertEqual(self.store.held_reports(), [])

    def test_duplicates_across_imports_and_source_rotation(self):
        item = alert()
        self.write(item, item)
        first = self.adapter.ingest(self.source, 'manager-one')
        self.assertEqual(first['duplicate_count'], 1)
        self.assertEqual(len(first['findings']), 1)
        rotated = self.root / 'rotated.json'
        rotated.write_text(json.dumps(item) + '\n')
        second = self.adapter.ingest(rotated, 'manager-one')
        self.assertEqual(second['duplicate_count'], 1)
        self.assertEqual(second['findings'], [])
        third = self.adapter.ingest(rotated, 'manager-two')
        self.assertEqual(len(third['findings']), 1)

    def test_malformed_unknown_and_oversize_inputs_are_incomplete(self):
        self.source.write_text(json.dumps(alert()) + '\n{broken\n' + json.dumps({'event': {'kind': 'new-format'}}) + '\n')
        report = self.adapter.ingest(self.source)
        self.assertEqual(report['status'], 'incomplete')
        self.assertEqual(len(report['skipped']), 2)
        self.assertEqual(report['rootkit_indicator_count'], 1)
        with patch('koios_sentinel.wazuh.MAX_LINE', 10):
            limited = self.adapter.ingest(self.source)
        self.assertEqual(limited['status'], 'failed')
        self.assertTrue(limited['errors'])

    def test_invalid_fields_and_duplicate_json_keys(self):
        malformed = []
        for key, value in [('level', True), ('level', -1), ('groups', 'rootcheck'), ('description', None)]:
            item = alert()
            item['rule'][key] = value
            malformed.append(item)
        self.write(*malformed)
        with self.source.open('a') as stream:
            stream.write('{"id":"a","id":"b"}\n')
        report = self.adapter.ingest(self.source)
        self.assertEqual(len(report['skipped']), 5)
        self.assertEqual(report['findings'], [])

    def test_missing_scanner_export_is_failed(self):
        report = self.adapter.ingest(self.root / 'missing')
        self.assertEqual(report['status'], 'failed')
        self.assertEqual(report['coverage']['checked'], 0)

    def test_private_evidence_excluded_from_exports_and_holds_summary(self):
        self.write(alert(), alert('syscheck'))
        report = self.adapter.ingest(self.source, source='private-manager-alias')
        exported = json.dumps(redacted(report)) + json.dumps(self.store.held_reports())
        for secret in ('private-host', 'private-raw-evidence', '192.0.2.5', 'customer', 'private-digest', 'private-manager-alias', str(self.source)):
            self.assertNotIn(secret, exported)
        self.assertEqual(redacted(report)['rootkit_indicator_count'], 1)

    def test_hold_survives_retention_until_explicit_release(self):
        self.write(alert())
        report = self.adapter.ingest(self.source)
        with self.store.connect() as db:
            db.execute("UPDATE reports SET started_at = '2000-01-01T00:00:00+00:00' WHERE id = ?", (report['id'],))
        self.assertEqual(self.store.prune(), 0)
        with self.assertRaises(ValueError):
            self.adapter.release(report['id'], '')
        self.assertEqual(len(self.store.held_reports()), 1)
        self.adapter.release(report['id'], 'Reviewed fixture evidence in trusted test environment')
        self.assertEqual(self.store.prune(), 1)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM wazuh_imported').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM reviews').fetchone()[0], 0)

    def test_failed_transaction_does_not_mark_evidence_imported(self):
        self.write(alert())
        with patch.object(self.store, 'insert_report', side_effect=sqlite3.OperationalError('fixture disk failure')):
            with self.assertRaises(sqlite3.OperationalError):
                self.adapter.ingest(self.source)
        self.assertEqual(self.store.reports(), [])
        self.assertEqual(self.adapter.ingest(self.source)['rootkit_indicator_count'], 1)


if __name__ == '__main__':
    unittest.main()
