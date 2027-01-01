"""Local recovery checks. Persist summaries only, never fixture decisions."""
import json
import sqlite3
import time
import uuid

from .jobs import exclusive
from .policy import Policy
from .scanner import utcnow

CHECKS = ('file', 'package', 'definitions')


def verified(name, result):
    if name == 'file':
        return all(result.get(key) is True for key in ('stop_persisted', 'replay_rejected', 'restored'))
    if name == 'definitions':
        return (result.get('original_restored') is True and result.get('fixture_detected') is True
                and result.get('system_database_modified') is False
                and result.get('interrupted_after') == ['activation', 'rollback'])
    if name == 'package':
        partial = result.get('before_configuration', {})
        for case, expected in ((result, ['2', '1']), (partial.get('upgrade', {}), ['unpacked-2', '1']),
                               (partial.get('rollback', {}), ['2', 'unpacked-1', '1'])):
            steps = case.get('transactions', [])
            if (case.get('restored') is not True or [step.get('package_state') for step in steps] != expected
                    or not all(step.get('backup_verified') is True for step in steps)
                    or steps[-1].get('phase') != 'restored'):
                return False
        return True
    return False


def evidence(store):
    with store.connect() as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit'").fetchone():
            return None
        row = db.execute("SELECT details FROM audit WHERE event='pilot_drill' ORDER BY sequence DESC LIMIT 1").fetchone()
    if not row:
        return None
    result = json.loads(row[0])
    if result['state'] == 'running':
        try:
            with exclusive(store.directory / 'pilot-drill.lock'):
                # Re-read after acquiring the lock in case the worker just finished.
                with store.connect() as db:
                    last = db.execute("SELECT details FROM audit WHERE event='pilot_drill' ORDER BY sequence DESC LIMIT 1").fetchone()
                if last:
                    result = json.loads(last[0])
                    if result['state'] == 'running':
                        result['state'] = 'interrupted'
                        for check in result['checks'].values():
                            if check['state'] == 'running':
                                check['state'] = 'interrupted'
        except BlockingIOError:
            pass
    return result


def run(store):
    from . import definition_drill, package_drill, recovery
    try:
        with exclusive(store.directory / 'pilot-drill.lock'), exclusive(store.directory / 'scan.lock'):
            return _run(store, (recovery.drill, package_drill.drill, definition_drill.drill))
    except BlockingIOError as exc:
        raise ValueError('A scan or recovery drill is already running') from exc


def _run(store, drills):
    policy = Policy(store)
    paused = policy.scan_controls()
    if paused():
        raise ValueError('Observation is paused')
    summary = dict(id=str(uuid.uuid4()), started_at=utcnow(), state='running',
                   checks={name: dict(state='not_run') for name in CHECKS})

    def record():
        summary['updated_at'] = utcnow()
        with store.connect() as db:
            policy._audit(db, 'pilot_drill', details=summary)

    for name, drill in zip(CHECKS, drills, strict=True):
        if paused():
            summary['state'] = 'paused'
            break
        check = summary['checks'][name]
        check['state'] = 'running'
        record()
        start = time.monotonic()
        try:
            result = drill()
            check['state'] = 'passed' if verified(name, result) else 'failed'
        except (ValueError, OSError, sqlite3.Error, RuntimeError) as exc:
            check.update(state='failed', error=type(exc).__name__)
        check['seconds'] = round(time.monotonic() - start, 2)
        record()
    else:
        summary['state'] = 'passed' if all(c['state'] == 'passed' for c in summary['checks'].values()) else 'failed'
    record()
    return summary
