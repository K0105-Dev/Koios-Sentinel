"""Crash journal and disposable recovery drill. No production mutation adapter."""
import json
import multiprocessing
import os
from pathlib import Path
import tempfile

from .policy import Action, Policy, classify
from .scanner import utcnow
from .store import Store
from dataclasses import replace

BEFORE = b'fixture version 1\n'
AFTER = b'fixture version 2\n'


def fixture_action(rollback=False, original=None):
    action = Action('restore', 'disposable/fixture', {
        'adapter': 'recovery_drill', 'previous': BEFORE.decode(), 'replacement': AFTER.decode(),
        'recovery': 'Restore verified backup after separate review'},
        'Exercise an interrupted change in a temporary workspace', reversible=True)
    if rollback:
        if not original:
            raise ValueError('Restoration requires the original request')
        return replace(action, reason='Restore the verified disposable backup',
                       parameters={'adapter': 'recovery_drill', 'original': original, 'previous': AFTER.decode(),
                                   'replacement': BEFORE.decode(), 'recovery': 'Reinspect the fixture'})
    return action


class Journal:
    def __init__(self, store):
        self.store = store
        self.policy = Policy(store)
        with store.connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS recovery_steps (
                request_id TEXT PRIMARY KEY REFERENCES action_requests(id) ON DELETE CASCADE,
                phase TEXT NOT NULL, updated TEXT NOT NULL, evidence TEXT NOT NULL)''')

    def claim_drill(self, identifier, rollback=False, original=None, archives=None, previous=None, unpack=False):
        if rollback != bool(original):
            raise ValueError('Invalid drill direction')
        if archives is None:
            action = fixture_action(rollback, original)
        else:
            from .package_drill import package_action
            action = package_action(archives, original, previous, unpack)
        self._claim_fixture(identifier, action, original)

    def _claim_fixture(self, identifier, action, original):
        rollback = bool(original)
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute("""SELECT 1 FROM settings WHERE key IN ('emergency_stop','maintenance_mode')
                              AND value != 'false'""").fetchone():
                raise ValueError('Work paused')
            result = db.execute("""UPDATE action_requests SET state='consumed'
                WHERE id=? AND state='approved' AND expires_at>? AND fingerprint=? AND action=? AND level=?""",
                (identifier, utcnow(), action.fingerprint(), action.canonical(), classify(action)['level']))
            if result.rowcount != 1:
                raise ValueError('No fresh unused drill decision for this exact change')
            if rollback:
                self._advance(db, original, 'review_required', 'restoring', {'request': identifier})
            db.execute('INSERT INTO recovery_steps VALUES (?,?,?,?)',
                       (identifier, 'applying' if rollback else 'preparing_backup', utcnow(),
                        json.dumps({'original': original} if rollback else {})))
            Policy._audit(db, 'drill_claimed', identifier, {'action': json.loads(action.canonical())})

    def transition(self, identifier, previous, phase, evidence):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if phase == 'applying' and db.execute("""SELECT 1 FROM settings
                    WHERE key IN ('emergency_stop','maintenance_mode') AND value != 'false'""").fetchone():
                raise ValueError('Work paused')
            self._advance(db, identifier, previous, phase, evidence)

    @staticmethod
    def _advance(db, identifier, previous, phase, evidence):
        result = db.execute("""UPDATE recovery_steps SET phase=?, updated=?, evidence=?
                              WHERE request_id=? AND phase=?""",
                            (phase, utcnow(), json.dumps(evidence), identifier, previous))
        if result.rowcount != 1:
            raise ValueError('Recovery step already changed')
        Policy._audit(db, 'drill_' + phase, identifier, evidence)

    def finish_restore(self, original, request, evidence):
        verified = evidence['actual'] == 'previous' and evidence['backup_verified']
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for identifier, phase, link in ((original, 'restoring', {'request': request}),
                                            (request, 'applying', {'original': original})):
                row = db.execute('SELECT evidence FROM recovery_steps WHERE request_id=? AND phase=?',
                                 (identifier, phase)).fetchone()
                if not row or json.loads(row[0]) != link:
                    raise ValueError('Restoration link changed')
            self._advance(db, request, 'applying', 'verified' if verified else 'review_required',
                          dict(evidence, original=original))
            self._advance(db, original, 'restoring', 'restored' if verified else 'review_required',
                          dict(evidence, request=request))

    def inspect(self, identifier):
        with self.store.connect() as db:
            row = db.execute('SELECT phase,evidence FROM recovery_steps WHERE request_id=?',
                             (identifier,)).fetchone()
        if not row:
            raise ValueError('Unknown recovery step')
        return {'phase': row[0], 'evidence': json.loads(row[1])}


def durable_write(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        output.write(content)
        output.flush()
        os.fsync(output.fileno())
    os.replace(output.name, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _interrupted_worker(folder, identifier):
    journal = Journal(Store(folder / 'state'))
    journal.claim_drill(identifier)
    target, backup = folder / 'fixture', folder / 'backup'
    if target.read_bytes() != BEFORE:
        raise ValueError('Unexpected previous state')
    durable_write(backup, BEFORE)
    if backup.read_bytes() != BEFORE or target.read_bytes() != BEFORE:
        raise ValueError('Backup or target changed')
    journal.transition(identifier, 'preparing_backup', 'applying', {'backup_verified': True})
    durable_write(target, AFTER)
    os._exit(73)  # Deliberately skip completion and cleanup in this disposable child.


def reconcile(folder, journal, identifier):
    step = journal.inspect(identifier)
    if step['phase'] == 'applying' and 'original' in step['evidence']:
        reconcile(folder, journal, step['evidence']['original'])
        return journal.inspect(identifier)
    if step['phase'] not in ('preparing_backup', 'applying', 'restoring'):
        return step
    def matches(name, expected):
        try:
            return (folder / name).read_bytes() == expected
        except OSError:
            return False
    actual = ('previous' if matches('fixture', BEFORE) else
              'replacement' if matches('fixture', AFTER) else 'unknown')
    verified = matches('backup', BEFORE)
    evidence = dict(interrupted_step=step['phase'], actual=actual, backup_verified=verified,
                    next_step='Review restoration' if actual == 'replacement' and verified else 'Inspect evidence')
    if step['phase'] == 'restoring':
        if actual == 'previous' and verified:
            evidence['next_step'] = 'Restoration verified'
        journal.finish_restore(identifier, step['evidence']['request'], evidence)
    else:
        journal.transition(identifier, step['phase'], 'review_required', evidence)
    return journal.inspect(identifier)


def _restore_worker(folder, identifier, request):
    journal = Journal(Store(folder / 'state'))
    journal.claim_drill(request, rollback=True, original=identifier)
    backup = (folder / 'backup').read_bytes()
    if backup != BEFORE or (folder / 'fixture').read_bytes() != AFTER:
        raise ValueError('Recovery evidence changed')
    if any(journal.store.setting(key, False) for key in ('emergency_stop', 'maintenance_mode')):
        raise ValueError('Work paused')
    durable_write(folder / 'fixture', backup)
    os._exit(73)


def interrupt(worker, *args):
    child = multiprocessing.get_context('spawn').Process(target=worker, args=args)
    child.start()
    child.join(20)
    if child.is_alive():
        child.kill()
        child.join()
        raise ValueError('Drill worker timed out')
    if child.exitcode != 73:
        raise ValueError('Worker did not reach the interruption point')


def drill():
    with tempfile.TemporaryDirectory(prefix='koios-drill-') as directory:
        folder = Path(directory)
        durable_write(folder / 'fixture', BEFORE)
        journal = Journal(Store(folder / 'state'))
        request = journal.policy.request(fixture_action())
        identifier = request['id']
        journal.policy.decide(identifier, request['fingerprint'], True)
        interrupt(_interrupted_worker, folder, identifier)
        journal.policy.control('emergency_stop', True)
        restarted = Journal(Store(folder / 'state'))
        step = reconcile(folder, restarted, identifier)
        if not restarted.store.setting('emergency_stop') or step['evidence']['actual'] != 'replacement':
            raise ValueError('Restart verification failed')
        restarted.policy.control('emergency_stop', False)
        try:
            restarted.claim_drill(identifier)
        except ValueError:
            pass
        else:
            raise ValueError('Consumed decision was reused')
        # Restore only the isolated fixture. Never route a host target through this drill.
        backup = (folder / 'backup').read_bytes()
        if backup != BEFORE or (folder / 'fixture').read_bytes() != AFTER:
            raise ValueError('Recovery evidence changed')
        recovery = restarted.policy.request(fixture_action(rollback=True, original=identifier))
        restarted.policy.decide(recovery['id'], recovery['fingerprint'], True)
        interrupt(_restore_worker, folder, identifier, recovery['id'])
        final = Journal(Store(folder / 'state'))
        restored = reconcile(folder, final, identifier)
        if restored['phase'] != 'restored' or final.inspect(recovery['id'])['phase'] != 'verified':
            raise ValueError('Restoration verification failed')
        return dict(scope='disposable fixture', interrupted=step, stop_persisted=True,
                    replay_rejected=True, restored=True, restoration=restored,
                    audit=list(reversed(final.policy.history())))
