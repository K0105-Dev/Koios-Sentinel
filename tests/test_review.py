from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from koios_sentinel.review import (CodexReviewer, ReviewError, ReviewQueue,
                                   codex_arguments, decode_response, validate_response)
from koios_sentinel.store import Store
from koios_sentinel.policy import Policy


def report():
    now = datetime.now(timezone.utc).isoformat()
    return {'schema_version': 1, 'id': str(uuid.uuid4()), 'event_type': 'scan',
            'started_at': now, 'finished_at': now, 'status': 'incomplete', 'severity': 'warning',
            'scope': ['/private/client-name'], 'files_discovered': 2, 'files_scanned': 1,
            'signature': {'version': 'private-custom-signature', 'age_hours': 60, 'stale': True},
            'findings': [], 'skipped': [{'path': '/private/client-name/secret.txt', 'reason': 'private error'}],
            'errors': ['private detailed scanner output']}


def response(report_id):
    return {'report_id': report_id, 'risk': 'unknown', 'summary': 'Coverage is incomplete.',
            'evidence': ['One skipped path.', 'Signature age exceeds 48 hours.'],
            'uncertainty': 'No filenames or scanner details were supplied.',
            'next_step': 'inspect_local_report'}


class FakeReviewer:
    timeout = 10

    def __init__(self, error=None):
        self.error = error
        self.payloads = []

    def review(self, payload):
        self.payloads.append(payload)
        if self.error:
            raise ReviewError(self.error)
        return response(payload['id'])


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / 'state')
        self.report = report()
        self.store.save(self.report)
        self.queue = ReviewQueue(self.store)

    def test_pages_cover_tied_timestamps_and_filter_without_losing_totals(self):
        with self.store.connect() as db:
            for i in range(104):
                self.store.insert_report(db, dict(self.report, id=f'fixture-{i}'))
        self.queue.import_response(self.report['id'], json.dumps(response(self.report['id'])))
        pages = [self.queue.page(number=i) for i in range(1, 6)]
        ids = [r['report_id'] for page in pages for r in page['items']]
        self.assertEqual(len(set(ids)), 105)
        self.assertEqual(ids[-1], self.report['id'])
        self.assertEqual(pages[0]['outstanding'], 104)
        self.assertEqual(pages[0]['pages'], 5)
        self.assertNotIn('secret.txt', json.dumps(pages))
        reviewed = self.queue.page('reviewed', 50)
        self.assertEqual(reviewed['number'], 1)
        self.assertEqual(reviewed['counts']['pending'], 104)
        self.assertEqual(reviewed['items'][0]['report_id'], self.report['id'])
        self.assertEqual(self.queue.page('failed')['items'], [])
        self.assertEqual(len(self.queue.items(-1, 'pending')), 104)

    def test_disabled_by_default_and_redacted_export(self):
        provider = FakeReviewer()
        self.assertEqual(self.queue.run(provider), [])
        self.assertEqual(provider.payloads, [])
        exported = json.dumps(self.queue.export(self.report['id']))
        for private in ('client-name', 'secret.txt', 'private error', 'private-custom-signature', 'private detailed'):
            self.assertNotIn(private, exported)
        self.assertIn('skipped_count', exported)
        self.assertEqual(self.queue.items()[0]['state'], 'pending')

    def test_success_is_durable_and_not_repeated(self):
        self.queue.configure(True)
        provider = FakeReviewer()
        outcome = self.queue.run(provider)
        self.assertEqual(outcome[0]['state'], 'reviewed')
        self.assertEqual(ReviewQueue(Store(self.root / 'state')).items()[0]['result'], response(self.report['id']))
        self.assertEqual(self.queue.run(provider), [])
        self.assertEqual(len(provider.payloads), 1)
        self.assertNotIn('scope', provider.payloads[0])

    def test_failure_backs_off_then_recovers(self):
        self.queue.configure(True)
        offline = FakeReviewer('provider_unavailable')
        self.assertEqual(self.queue.run(offline)[0]['state'], 'failed')
        self.assertEqual(self.queue.run(offline), [])
        self.assertEqual(len(offline.payloads), 1)
        failed = self.queue.items()[0]
        self.assertEqual(failed['attempts'], 1)
        self.assertIsNotNone(failed['next_attempt_at'])
        with self.store.connect() as db:
            db.execute("UPDATE reviews SET next_attempt_at = '2000-01-01T00:00:00+00:00'")
        self.store.set_setting('review_backoff_until', '2000-01-01T00:00:00+00:00')
        self.assertEqual(self.queue.run(FakeReviewer())[0]['state'], 'reviewed')
        self.assertEqual(self.queue.items()[0]['attempts'], 2)

    def test_quota_failure_does_not_drain_queue(self):
        self.store.save(report())
        self.queue.configure(True)
        provider = FakeReviewer('usage_limit')
        self.assertEqual(len(self.queue.run(provider, limit=5)), 1)
        self.assertEqual(len(provider.payloads), 1)
        self.assertEqual(self.queue.run(provider, limit=5), [])
        self.assertEqual(len(provider.payloads), 1)
        failed = next(item for item in self.queue.items() if item['state'] == 'failed')
        delay = datetime.fromisoformat(failed['next_attempt_at']) - datetime.now(timezone.utc)
        self.assertGreater(delay.total_seconds(), 3500)

    def test_expired_before_reclaim_cannot_publish_or_set_cooldown(self):
        self.queue.configure(True)
        claim = self.queue.claim()
        with self.store.connect() as db:
            db.execute("UPDATE reviews SET lease_until = '2000-01-01T00:00:00+00:00'")
        self.assertFalse(self.queue.finish(claim, result=response(self.report['id'])))
        self.assertFalse(self.queue.finish(claim, error='usage_limit'))
        self.assertIsNone(self.queue.status()['retry_after'])
        replacement = self.queue.claim()
        self.assertTrue(self.queue.finish(replacement, result=response(self.report['id'])))

    def test_atomic_claim_and_stale_worker_cannot_overwrite(self):
        self.queue.configure(True)
        with ThreadPoolExecutor(max_workers=2) as threads:
            claims = list(threads.map(lambda _: self.queue.claim(), range(2)))
        self.assertEqual(sum(claim is not None for claim in claims), 1)
        old = next(claim for claim in claims if claim is not None)
        with self.store.connect() as db:
            db.execute("UPDATE reviews SET lease_until = '2000-01-01T00:00:00+00:00'")
        new = self.queue.claim()
        self.assertNotEqual(old['lease_token'], new['lease_token'])
        self.assertFalse(self.queue.finish(old, result=response(self.report['id'])))
        self.assertTrue(self.queue.finish(new, result=response(self.report['id'])))

    def test_controls_block_new_claims(self):
        self.queue.configure(True)
        for control in ('emergency_stop', 'maintenance_mode'):
            self.store.set_setting(control, True)
            self.assertIsNone(self.queue.claim())
            self.store.set_setting(control, False)
        self.queue.configure(False)
        self.assertIsNone(self.queue.claim())

    def test_pause_resume_rejects_old_results_without_backoff(self):
        self.queue.configure(True)
        policy = Policy(self.store)
        for control in ('maintenance_mode', 'emergency_stop'):
            claim = self.queue.claim()
            policy.control(control, True)
            policy.control(control, False)
            self.assertFalse(self.queue.active(claim))
            self.assertFalse(self.queue.finish(claim, result=response(self.report['id'])))
            self.assertEqual(self.queue.items()[0]['state'], 'pending')
            self.assertIsNone(self.queue.status()['retry_after'])

    def test_disable_kills_running_reviewer_and_preserves_queue(self):
        marker = self.root / 'running'
        self.fake_codex(f"""import os, pathlib, sys, time
sys.stdin.read()
pathlib.Path({str(marker)!r}).write_text(str(os.getpid()))
time.sleep(15)
""")
        self.queue.configure(True)
        with ThreadPoolExecutor(max_workers=1) as executor:
            job = executor.submit(self.queue.run, CodexReviewer(timeout=8))
            deadline = time.monotonic() + 4
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(marker.exists())
            self.queue.configure(False)
            self.assertEqual(job.result(timeout=3)[0]['state'], 'superseded')
        with self.assertRaises(ProcessLookupError):
            os.kill(int(marker.read_text()), 0)
        self.assertIsNone(self.queue.status()['retry_after'])
        self.assertEqual(self.queue.items()[0]['state'], 'pending')
        self.queue.configure(True)
        self.assertEqual(self.queue.claim()['report']['id'], self.report['id'])

    def test_invalid_output_never_becomes_reviewed(self):
        valid = response(self.report['id'])
        variants = [dict(valid, report_id='another-report'), dict(valid, command='delete something'),
                    dict(valid, next_step='execute_shell'), dict(valid, summary='x' * 2001),
                    dict(valid, evidence=['ok', {'command': 'anything'}]), dict(valid, risk=None)]
        for value in variants:
            with self.subTest(value=value), self.assertRaises(ReviewError):
                self.queue.import_response(self.report['id'], json.dumps(value))
        with self.assertRaises(ReviewError):
            decode_response('{"risk":"low","risk":"critical"}', self.report['id'])
        with self.assertRaises(ReviewError):
            decode_response('x' * 65537, self.report['id'])
        self.assertEqual(self.queue.items()[0]['state'], 'pending')

    def test_manual_review_works_without_cloud_enabled(self):
        valid = response(self.report['id'])
        self.queue.import_response(self.report['id'], json.dumps(valid))
        item = self.queue.items()[0]
        self.assertEqual(item['state'], 'reviewed')
        self.assertEqual(item['provider'], 'manual')
        self.assertFalse(self.queue.status()['enabled'])
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM settings').fetchone()[0], 0)

    def test_legacy_queue_migration_keeps_rows(self):
        again = ReviewQueue(self.store)
        self.assertEqual(again.items()[0]['report_id'], self.report['id'])
        self.assertEqual(again.items()[0]['attempts'], 0)

    def test_monthly_review_alert_waits_for_validated_response(self):
        monthly = report()
        monthly.update(event_type='monthly_review', severity='info', coverage={'unit':'checks', 'discovered':1, 'checked':1})
        self.store.save(monthly)
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM alerts WHERE report_id = ?', (monthly['id'],)).fetchone()[0], 0)
        self.queue.import_response(monthly['id'], json.dumps(response(monthly['id'])))
        self.queue.import_response(monthly['id'], json.dumps(response(monthly['id'])))
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM alerts WHERE report_id = ?', (monthly['id'],)).fetchone()[0], 1)

    def fake_codex(self, body):
        path = self.root / 'codex'
        path.write_text('#!/usr/bin/env python3\n' + body)
        path.chmod(0o700)
        self.enterContext(patch('koios_sentinel.review.codex_executable', return_value=str(path)))
        self.enterContext(patch('koios_sentinel.review.isolated_command',
                                side_effect=lambda exe, folder, offline: codex_arguments(exe, folder)))

    def test_codex_process_receives_only_redacted_evidence_and_safe_flags(self):
        self.fake_codex('''import json, os, pathlib, sys
args = sys.argv[1:]
assert '--ignore-user-config' in args and '--ephemeral' in args
assert args[args.index('--sandbox') + 1] == 'read-only'
assert '--no-subagents' in args and '--no-read-memories' in args
disabled = [args[i+1] for i, arg in enumerate(args) if arg == '--disable']
assert 'shell_tool' in disabled and 'view_image' in disabled and 'plugins' in disabled
assert 'forced_login_method="chatgpt"' in args
assert 'OPENAI_API_KEY' not in os.environ and 'CODEX_API_KEY' not in os.environ
raw = sys.stdin.read()
assert 'client-name' not in raw and 'secret.txt' not in raw
payload = json.loads(raw.split('REPORT:\\n', 1)[1])
result = {'report_id': payload['id'], 'risk': 'unknown', 'summary': 'Incomplete coverage.', 'evidence': [], 'uncertainty': 'Missing evidence.', 'next_step': 'inspect_local_report'}
pathlib.Path(args[args.index('--output-last-message') + 1]).write_text(json.dumps(result))
''')
        self.queue.configure(True)
        with patch.dict(os.environ, {'OPENAI_API_KEY': 'test-not-real', 'CODEX_API_KEY': 'test-not-real'}):
            outcome = self.queue.run(CodexReviewer(timeout=5))
        self.assertEqual(outcome[0]['state'], 'reviewed')

    def test_missing_sandbox_does_not_run_directly(self):
        with patch('koios_sentinel.review.codex_executable', return_value='/codex'), \
                patch('koios_sentinel.review.isolated_command', side_effect=FileNotFoundError), \
                patch('koios_sentinel.review.subprocess.Popen') as spawn:
            with self.assertRaisesRegex(ReviewError, '^provider_unavailable$'):
                CodexReviewer().review(self.queue.export(self.report['id'])['report'])
            spawn.assert_not_called()

    def test_codex_failure_and_timeout_are_sanitized(self):
        self.fake_codex("import sys\nprint('usage limit: private-provider-data', file=sys.stderr)\nsys.exit(1)\n")
        with self.assertRaisesRegex(ReviewError, '^usage_limit$'):
            CodexReviewer().review(self.queue.export(self.report['id'])['report'])
        self.fake_codex('import time\ntime.sleep(10)\n')
        with self.assertRaisesRegex(ReviewError, '^timed_out$'):
            CodexReviewer(timeout=1).review(self.queue.export(self.report['id'])['report'])


if __name__ == '__main__':
    unittest.main()
