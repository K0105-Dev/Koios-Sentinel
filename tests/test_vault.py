import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from koios_sentinel import vault
from koios_sentinel.events import new_report, finish_report
from koios_sentinel.policy import Policy
from koios_sentinel.store import Store


class VaultTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.enterContext(patch.object(Path, 'home', return_value=self.home))
        self.enterContext(patch('koios_sentinel.quarantine.verify_detection'))
        self.store = Store(self.home / 'state')
        self.policy = Policy(self.store)
        self.path = self.home / 'Downloads' / 'fixture'
        self.path.parent.mkdir()
        self.path.write_bytes(b'ordinary file')
        self.path.chmod(0o700)
        report = new_report('scan', [str(self.path)], 'files')
        report['findings'] = [dict(path=str(self.path), signature='Fixture')]
        self.store.save(finish_report(report))
        self.report = report['id']
        with patch('koios_sentinel.vault.pilot', return_value={'observed_days': 7}):
            vault.enable(self.store, True)

    def approve(self, restore=None):
        action = vault.plan(self.store, self.report, 1, restore)
        request = self.policy.request(action)
        args = request['id'], request['fingerprint']
        self.assertEqual(self.policy.decide(*args, True)['state'], 'approved')
        return args

    def test_mount_check_before_review_and_again_before_mode_change(self):
        action = vault.plan(self.store, self.report, 1)
        for ids in ([1, 1, 2], [2, 1, 1], [1, 2, 1]):
            with patch.object(vault, 'mount_id', side_effect=ids):
                with self.assertRaisesRegex(ValueError, 'same mount'):
                    vault.plan(self.store, self.report, 1)
            with patch.object(vault, 'mount_id', side_effect=ids):
                with self.assertRaisesRegex(ValueError, 'same mount'):
                    vault.move(action)
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o700)
            self.assertFalse(Path(action.parameters['destination']).exists())

    def test_missing_mount_evidence_fails_closed(self):
        for raw in ('', 'mnt_id: invalid', 'pos: 12'):
            with patch.object(Path, 'read_text', return_value=raw):
                with self.assertRaisesRegex(ValueError, 'Cannot verify'):
                    vault.mount_id(0)

    def test_revocation_before_and_after_worker_claim(self):
        args = self.approve()
        self.assertEqual(self.policy.open_requests()['items'][0]['id'], args[0])
        with self.assertRaises(ValueError):
            self.policy.revoke_move(args[0], 'wrong')
        self.assertEqual(self.policy.revoke_move(*args)['state'], 'revoked')
        with self.assertRaises(ValueError):
            vault.apply(self.store, *args)
        self.assertTrue(self.path.exists())
        self.assertEqual(self.policy.open_requests()['total'], 0)
        next_move = self.approve()
        vault.apply(self.store, *next_move)
        with self.assertRaises(ValueError):
            self.policy.revoke_move(*next_move)
        self.assertFalse(self.path.exists())

    def test_revoke_racing_worker_claim_has_one_winner(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        args = self.approve()
        ready = Barrier(2, timeout=5)
        claim = vault._apply_locked

        def synchronized_claim(*values):
            ready.wait()
            return claim(*values)

        def withdraw():
            ready.wait()
            return self.policy.revoke_move(*args)

        with patch.object(vault, '_apply_locked', synchronized_claim), ThreadPoolExecutor(2) as workers:
            applied = workers.submit(vault.apply, self.store, *args)
            revoked = workers.submit(withdraw)
        if revoked.exception() is None:
            self.assertEqual(revoked.result()['state'], 'revoked')
            self.assertIsInstance(applied.exception(), ValueError)
            self.assertEqual(self.path.read_bytes(), b'ordinary file')
            self.assertEqual(vault.journal(self.store), [])
        else:
            self.assertIsInstance(revoked.exception(), ValueError)
            self.assertEqual(applied.result()['phase'], 'quarantined')
            self.assertFalse(self.path.exists())
        self.assertEqual(self.policy.open_requests()['total'], 0)

    def test_round_trip_and_no_replay(self):
        first = self.approve()
        self.assertEqual(vault.apply(self.store, *first)['phase'], 'quarantined')
        self.assertFalse(self.path.exists())
        held = Path(vault.journal(self.store)[0]['action']['parameters']['destination'])
        self.assertEqual(held.stat().st_mode & 0o777, 0o400)
        with self.assertRaises(ValueError):
            vault.apply(self.store, *first)
        self.policy.prune(days=-1)
        second = self.approve(first[0])
        self.assertEqual(vault.apply(self.store, *second)['phase'], 'restored')
        self.assertEqual(self.path.read_bytes(), b'ordinary file')
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertFalse(held.exists())
        with self.assertRaises(ValueError):
            self.approve(first[0])

    def test_occupied_destination(self):
        first = self.approve()
        vault.apply(self.store, *first)
        second = self.approve(first[0])
        self.path.write_bytes(b'other')
        with self.assertRaises(ValueError):
            vault.apply(self.store, *second)
        self.assertEqual(self.path.read_bytes(), b'other')

    def test_pilot_and_controls(self):
        args = self.approve()
        vault.enable(self.store, False)
        self.assertEqual(self.policy.get(args[0])['state'], 'cancelled')
        with self.assertRaises(ValueError):
            vault.enable(self.store, True)
        with self.assertRaises(ValueError):
            self.approve()
        self.assertTrue(self.path.exists())

    def test_stop_and_maintenance(self):
        args = self.approve()
        self.policy.control('maintenance_mode', True)
        with self.assertRaises(ValueError):
            vault.apply(self.store, *args)
        self.policy.control('maintenance_mode', False)
        self.policy.control('emergency_stop', True)
        self.policy.control('emergency_stop', False)
        with self.assertRaises(ValueError):
            vault.apply(self.store, *args)
        self.assertTrue(self.path.exists())

    def test_crash_after_move(self):
        args = self.approve()
        with patch('koios_sentinel.vault.reconcile', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                vault.apply(self.store, *args)
        self.assertEqual(vault.journal(self.store)[0]['phase'], 'applying')
        self.assertEqual(vault.inspect_moves(self.store)[0]['phase'], 'quarantined')
        self.assertEqual(vault.inspect_moves(self.store)[0]['phase'], 'quarantined')
        with self.assertRaises(ValueError):
            vault.apply(self.store, *args)

    def test_changed_source_and_review_only_never_move(self):
        review = self.policy.request(vault.quarantine_preview(self.store, self.report, 1))
        args = review['id'], review['fingerprint']
        self.policy.decide(*args, True)
        with self.assertRaises(ValueError):
            vault.apply(self.store, *args)
        args = self.approve()
        self.path.write_text('different')
        with self.assertRaises(ValueError):
            vault.apply(self.store, *args)
        self.assertEqual(self.path.read_text(), 'different')

    def test_racing_destination_cannot_be_replaced(self):
        args = self.approve()
        original = vault.move
        def collide(action):
            dest = Path(action.parameters['destination'])
            dest.parent.mkdir(mode=0o700)
            dest.write_bytes(b'occupied')
            original(action)
        with patch('koios_sentinel.vault.move', side_effect=collide):
            with self.assertRaises(OSError):
                vault.apply(self.store, *args)
        entry = vault.inspect_moves(self.store)[0]
        self.assertEqual(entry['phase'], 'review_required')
        self.assertEqual(Path(entry['action']['parameters']['destination']).read_bytes(), b'occupied')
        self.assertEqual(self.path.read_bytes(), b'ordinary file')

    def test_exit_at_rename_boundaries(self):
        import ctypes
        import multiprocessing
        original = ctypes.CDLL(None, use_errno=True).renameat2

        def interrupt(args, after):
            def stop_at_move(*params):
                if after and original(*params) != 0:
                    os._exit(91)
                os._exit(73)
            with patch('koios_sentinel.vault.ctypes.CDLL') as library:
                library.return_value.renameat2 = stop_at_move
                vault.apply(self.store, *args)

        for after in (False, True):
            self.path.chmod(0o700)
            args = self.approve()
            process = multiprocessing.get_context('fork').Process(target=interrupt, args=(args, after))
            process.start()
            process.join(5)
            if process.is_alive():
                process.kill()
                process.join()
            self.assertEqual(process.exitcode, 73)
            entry = next(row for row in vault.inspect_moves(self.store) if row['id'] == args[0])
            self.assertEqual(entry['phase'], 'quarantined' if after else 'review_required')
            actual = Path(entry['action']['parameters']['destination']) if after else self.path
            self.assertEqual(actual.stat().st_mode & 0o777, 0o400)
            self.assertEqual(actual.read_bytes(), b'ordinary file')
            if not after:
                self.assertEqual(self.policy.history()[0]['details']['source_mode'], '0400')
            with self.assertRaises(ValueError):
                vault.apply(self.store, *args)

    def test_watchdog_waits_for_active_claim_and_alerts_once_after_crash(self):
        from koios_sentinel.alerts import Alerts, notification_text
        from koios_sentinel.store import redacted
        from koios_sentinel.watchdog import check
        args = self.approve()
        with patch('koios_sentinel.vault.move', side_effect=OSError('interruption')):
            with self.assertRaises(OSError):
                vault.apply(self.store, *args)
        with vault.move_lock(self.store) as acquired:
            self.assertTrue(acquired)
            self.assertEqual(vault.recover_pending(self.store), [])
            self.assertEqual(vault.journal(self.store)[0]['phase'], 'applying')
        self.policy.control('emergency_stop', True)
        with patch('koios_sentinel.vault.move') as move:
            for _ in range(2):
                check(self.store, probe=lambda _: {'state': 'idle'})
            move.assert_not_called()
        alert, = Alerts(self.store).items()
        report = self.store.get(alert['report_id'])
        self.assertEqual(report['event_type'], 'vault_recovery')
        self.assertEqual(report['move']['phase'], 'review_required')
        self.assertEqual(report['move']['source_mode'], '0700')
        self.assertEqual(report['source'], str(self.path))
        self.assertNotIn(str(self.path), str(redacted(report)))
        self.assertNotIn(args[0], str(redacted(report)))
        self.assertNotIn(str(self.path), notification_text(report, alert['kind'])[1])
        self.assertTrue(self.path.is_file())

    def test_interrupted_restore_is_verified_without_duplicate_alert(self):
        from koios_sentinel.alerts import Alerts
        first = self.approve()
        vault.apply(self.store, *first)
        restore = self.approve(first[0])
        with patch('koios_sentinel.vault.reconcile', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                vault.apply(self.store, *restore)
        result, = vault.recover_pending(self.store)
        self.assertEqual(result['phase'], 'restored')
        self.assertEqual(vault.recover_pending(self.store), [])
        self.assertEqual(Alerts(self.store).items(), [])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.store.reports()[0]['move']['phase'], 'restored')
