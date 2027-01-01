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


    def poll(self):
        return Wazuh(self.store).ingest(self.source, incremental=True)

    def test_watcher_waits_for_newline_and_restarts_from_committed_position(self):
        data = json.dumps(alert())
        self.source.write_text(data[:12])
        self.assertIsNone(self.poll())
        self.source.write_text(data + '\n')
        first = self.poll()
        self.assertEqual(first['rootkit_indicator_count'], 1)
        self.assertIsNone(self.poll())
        with self.source.open('a') as stream:
            stream.write(json.dumps(alert('syscheck')) + '\n')
        second = self.poll()
        self.assertEqual(second['start_offset'], first['end_offset'])
        self.assertEqual(second['integrity_alert_count'], 1)
        self.assertEqual(second['duplicate_count'], 0)
        self.assertEqual(len(self.store.reports()), 2)

    def test_live_rotation_drains_unlinked_batches_and_holds_evidence(self):
        self.write(alert('syscheck'))
        watch = self.adapter.watch(self.source)
        self.addCleanup(watch.close)
        with patch('koios_sentinel.wazuh.time.sleep') as sleep, patch('koios_sentinel.wazuh.MAX_ALERTS', 1):
            sleep.side_effect = [None] * 6 + [AssertionError('watcher stalled')]
            first = next(watch)
            with self.source.open('a') as writer:
                for identifier in ('late1', 'late2'):
                    writer.write(json.dumps(dict(alert(), id=identifier)) + '\n')
            self.source.unlink()
            self.write(dict(alert('syscheck'), id='replacement'))
            late = next(watch)
            self.assertEqual(late['start_offset'], first['end_offset'])
            self.assertEqual(late['findings'][0]['source_event_id'], 'late1')
            self.assertEqual(next(watch)['findings'][0]['source_event_id'], 'late2')
            replacement = next(watch)
            self.assertEqual(replacement['findings'][0]['source_event_id'], 'replacement')
            self.assertEqual(replacement['status'], 'incomplete')
            self.assertEqual(len(self.store.held_reports()), 2)
        watch.close()
        self.assertIsNone(self.poll())

    def test_live_rotation_partial_tail_does_not_block_or_join_next_file(self):
        self.write(alert())
        watch = self.adapter.watch(self.source)
        self.addCleanup(watch.close)
        with patch('koios_sentinel.wazuh.time.sleep', side_effect=[None, AssertionError('stalled')]):
            next(watch)
            with self.source.open('a') as writer:
                writer.write('{"incomplete":')
            self.source.rename(self.root / 'old')
            self.write(alert('syscheck'))
            replacement = next(watch)
            self.assertEqual(replacement['integrity_alert_count'], 1)
            self.assertEqual(replacement['start_offset'], 0)
            self.assertTrue(replacement['skipped'])

    def test_rotation_and_copy_truncate_surface_gaps(self):
        self.write(alert())
        self.poll()
        self.source.rename(self.root / 'alerts.old')
        self.write(alert(), alert('syscheck'))
        rotated = self.poll()
        self.assertEqual(rotated['status'], 'incomplete')
        self.assertEqual(rotated['duplicate_count'], 1)
        self.assertEqual(rotated['integrity_alert_count'], 1)
        self.write(dict(alert(), id='new', full_log='z' * 2000))
        rewritten = self.poll()
        self.assertEqual(rewritten['start_offset'], 0)
        self.assertEqual(rewritten['rootkit_indicator_count'], 1)
        self.assertEqual(len(self.store.held_reports()), 2)

    def test_watch_transaction_and_stop(self):
        self.write(alert())
        self.store.set_setting('emergency_stop', True)
        self.assertIsNone(self.poll())
        self.store.set_setting('emergency_stop', False)
        with patch.object(self.store, 'insert_report', side_effect=sqlite3.OperationalError('disk full')):
            with self.assertRaises(sqlite3.OperationalError):
                self.poll()
        self.assertEqual(self.poll()['rootkit_indicator_count'], 1)
        self.assertIsNone(self.poll())

    def test_oversized_record_cannot_inject_a_tail(self):
        self.source.write_bytes(b'x' * 513)
        with patch('koios_sentinel.wazuh.MAX_LINE', 512):
            self.assertEqual(len(self.poll()['skipped']), 1)
            with self.source.open('a') as stream:
                stream.write(json.dumps(alert()) + '\n' + json.dumps(alert('syscheck')) + '\n')
            report = self.poll()
            self.assertEqual(report['rootkit_indicator_count'], 0)
            self.assertEqual(report['integrity_alert_count'], 1)
            self.assertIsNone(self.poll())

    def test_unavailable_source_reports_once_per_outage(self):
        self.assertEqual(self.poll()['status'], 'failed')
        self.assertIsNone(self.poll())
        self.source.touch()
        self.assertIsNone(self.poll())
        self.source.unlink()
        self.assertEqual(self.poll()['status'], 'failed')

    def test_bounded_batches_and_distinct_paths(self):
        self.write(alert(), alert('syscheck'))
        with patch('koios_sentinel.wazuh.MAX_ALERTS', 1):
            self.assertEqual(self.poll()['rootkit_indicator_count'], 1)
            self.assertEqual(self.poll()['integrity_alert_count'], 1)
            self.assertIsNone(self.poll())
        with self.assertRaisesRegex(ValueError, 'distinct alias'):
            self.adapter.ingest(self.root / 'other', incremental=True)


if __name__ == '__main__':
    unittest.main()
