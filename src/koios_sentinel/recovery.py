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


def fixture_action(rollback=False):
    action = Action('restore', 'disposable/fixture', {
        'adapter': 'recovery_drill', 'previous': BEFORE.decode(), 'replacement': AFTER.decode(),
        'recovery': 'Restore verified backup after separate review'},
        'Exercise an interrupted change in a temporary workspace', reversible=True)
    if rollback:
        return replace(action, reason='Restore the verified disposable backup',
                       parameters={'adapter': 'recovery_drill', 'previous': AFTER.decode(),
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

    def claim_drill(self, identifier, rollback=False):
        action = fixture_action(rollback)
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
            db.execute('INSERT INTO recovery_steps VALUES (?,?,?,?)',
                       (identifier, 'preparing_backup', utcnow(), '{}'))
            Policy._audit(db, 'drill_claimed', identifier, {'action': json.loads(action.canonical())})

    def transition(self, identifier, previous, phase, evidence):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if phase == 'applying' and db.execute("""SELECT 1 FROM settings
                    WHERE key IN ('emergency_stop','maintenance_mode') AND value != 'false'""").fetchone():
                raise ValueError('Work paused')
            result = db.execute("""UPDATE recovery_steps SET phase=?, updated=?, evidence=?
                                  WHERE request_id=? AND phase=?""",
                                (phase, utcnow(), json.dumps(evidence), identifier, previous))
            if result.rowcount != 1:
                raise ValueError('Recovery step already changed')
            Policy._audit(db, 'drill_' + phase, identifier, evidence)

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
    if step['phase'] not in ('preparing_backup', 'applying'):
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
    journal.transition(identifier, step['phase'], 'review_required', evidence)
    return journal.inspect(identifier)


def drill():
    with tempfile.TemporaryDirectory(prefix='koios-drill-') as directory:
        folder = Path(directory)
        durable_write(folder / 'fixture', BEFORE)
        journal = Journal(Store(folder / 'state'))
        request = journal.policy.request(fixture_action())
        identifier = request['id']
        journal.policy.decide(identifier, request['fingerprint'], True)
        child = multiprocessing.get_context('spawn').Process(target=_interrupted_worker, args=(folder, identifier))
        child.start()
        child.join(20)
        if child.is_alive():
            child.kill()
            child.join()
            raise ValueError('Drill worker timed out')
        if child.exitcode != 73:
            raise ValueError('Worker did not reach the interruption point')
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
        recovery = restarted.policy.request(fixture_action(rollback=True))
        restarted.policy.decide(recovery['id'], recovery['fingerprint'], True)
        restarted.claim_drill(recovery['id'], rollback=True)
        restarted.transition(recovery['id'], 'preparing_backup', 'applying', {'original': identifier})
        restarted.transition(identifier, 'review_required', 'restoring', {'request': recovery['id']})
        durable_write(folder / 'fixture', backup)
        if (folder / 'fixture').read_bytes() != BEFORE:
            raise ValueError('Restoration verification failed')
        restarted.transition(recovery['id'], 'applying', 'verified', {'verified': True})
        restarted.transition(identifier, 'restoring', 'restored', {'verified': True})
        return dict(scope='disposable fixture', interrupted=step, stop_persisted=True,
                    replay_rejected=True, restored=True, audit=list(reversed(restarted.policy.history())))
