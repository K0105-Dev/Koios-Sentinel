"""Linux owner-directed file moves. No automatic deletion or replay."""
import ctypes
from dataclasses import replace
from datetime import date, timedelta
import hashlib
import json
import os
from pathlib import Path
import stat

from .pilot import pilot
from .policy import Action, Policy
from .quarantine import LIMIT, identity, open_target, quarantine_preview
from .scanner import utcnow


def check_controls(db):
    flags = dict(db.execute("SELECT key,value FROM settings WHERE key IN ('maintenance_mode','emergency_stop','vault_enabled')"))
    if flags.get('vault_enabled') != 'true' or any(flags.get(k, 'false') != 'false'
            for k in ('maintenance_mode', 'emergency_stop')):
        raise ValueError('File moves are disabled or paused')


def enable(store, enabled):
    if type(enabled) is not bool:
        raise ValueError('An explicit vault setting is required')
    if enabled and pilot(store, date.today() - timedelta(days=1))['observed_days'] != 7:
        raise ValueError('Seven prior local days of usable daily scans are required')
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute("INSERT OR REPLACE INTO settings VALUES ('vault_enabled',?)", (json.dumps(enabled),))
        if enabled:
            check_controls(db)
        else:
            db.execute("""UPDATE action_requests SET state='cancelled', decided_at=?
                WHERE state IN ('pending','approved') AND json_extract(action,'$.parameters.adapter')='owner_file_move'""",
                       (utcnow(),))
        Policy._audit(db, 'vault_enabled' if enabled else 'vault_disabled')


def journal(store):
    with store.connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS file_moves (
            id TEXT PRIMARY KEY, action TEXT NOT NULL, phase TEXT NOT NULL, updated TEXT NOT NULL)''')
        return [dict(id=i, action=json.loads(a), phase=p, updated=t) for i,a,p,t in db.execute(
            'SELECT id,action,phase,updated FROM file_moves ORDER BY rowid DESC')]


def verify_file(path, expected, digest):
    with open_target(path) as stream:
        before = identity(os.fstat(stream.fileno()))
        if (before != expected or hashlib.sha256(stream.read(LIMIT+1)).hexdigest() != digest
                or identity(os.fstat(stream.fileno())) != expected or identity(path.lstat()) != expected):
            raise ValueError('File changed since review')


def plan(store, report_id=None, finding=None, restore=None):
    with store.connect() as db:
        check_controls(db)
    if os.geteuid() == 0:
        raise ValueError('Run file moves as the owning desktop user')
    root = store.directory.resolve()
    vault = root / 'quarantine'
    if root.is_relative_to(Path.home() / 'Downloads'):
        raise ValueError('Vault must be outside Downloads')
    for directory in (root, vault):
        if not os.path.lexists(directory):
            continue
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('Private state and quarantine directories required')
    if restore is None:
        action = quarantine_preview(store, report_id, finding)
        params = dict(action.parameters, adapter='owner_file_move', simulation_only=False, destination_mode='0400',
                      preparation='Restrict the source to owner-read-only before moving. An interruption may leave it read-only in Downloads.')
        target = Path(action.target)
        destination = Path(params['destination'])
        action = replace(action, parameters=params, reason='Move this detection into private quarantine')
    else:
        row = next((r for r in journal(store) if r['id'] == restore and r['phase'] == 'quarantined'), None)
        if not row:
            raise ValueError('Verified quarantine entry required')
        prior = row['action']
        params = prior['parameters']
        target = vault / params['sha256']
        destination = Path(prior['target'])
        if (target.parent != vault or not destination.is_relative_to(Path.home() / 'Downloads')
                or destination.resolve() != destination):
            raise ValueError('Invalid restoration path')
        current = identity(target.lstat())
        if any(current[k] != params['identity'][k] for k in ('device','inode','size','uid','gid','mtime_ns')) or current['mode'] != 0o400:
            raise ValueError('Quarantine file identity changed')
        verify_file(target, current, params['sha256'])
        action = Action('restore', str(target), dict(adapter='owner_file_move', original=restore,
            destination=str(destination), destination_mode='0600', identity=current, sha256=params['sha256'],
            risk='This file was flagged by ClamAV. Restoring it may expose the device to harm.',
            recovery='Rescan before opening. A new quarantine requires separate approval.'),
            'Restore a flagged file without execute permissions', disruptive=True)
    if os.path.lexists(destination):
        raise ValueError('Destination occupied')
    parent = destination.parent if destination.parent.exists() else root
    if parent.stat().st_dev != target.stat().st_dev:
        raise ValueError('Cross-filesystem moves are unsupported')
    return action


def revalidate(store, action):
    params = action.parameters
    return plan(store, params.get('report_id'), params.get('finding'), params.get('original'))


def open_directory(path):
    parent = os.open('/', os.O_PATH | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        return os.open('.', os.O_RDONLY | os.O_DIRECTORY, dir_fd=parent)
    finally:
        os.close(parent)


def move(action):
    source, dest = Path(action.target), Path(action.parameters['destination'])
    params = action.parameters
    if action.operation == 'quarantine':
        dest.parent.mkdir(mode=0o700, exist_ok=True)
    if source.resolve(strict=True) != source or dest.parent.resolve(strict=True) != dest.parent:
        raise ValueError('Path changed')
    src = open_directory(source.parent)
    try:
        dst = open_directory(dest.parent)
        try:
            private = os.fstat(dst if action.operation == 'quarantine' else src)
            if private.st_uid != os.getuid() or private.st_mode & 0o077:
                raise ValueError('Unsafe quarantine directory')
            with open_target(source) as stream:
                fd = stream.fileno()
                expected = params['identity']
                if (identity(os.fstat(fd)) != expected or
                        hashlib.sha256(stream.read(LIMIT+1)).hexdigest() != params['sha256'] or
                        identity(os.stat(source.name, dir_fd=src, follow_symlinks=False)) != expected):
                    raise ValueError('Source changed')
                rename = getattr(ctypes.CDLL(None, use_errno=True), 'renameat2', None)
                if rename is None:
                    raise ValueError('Atomic no-overwrite rename is unavailable')
                if action.operation == 'quarantine':
                    # Do not publish executable bytes in the vault, even briefly.
                    try:
                        os.stat(dest.name, dir_fd=dst, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise FileExistsError('Destination occupied')
                    os.fchmod(fd, 0o400)
                    os.fsync(fd)
                    prepared = identity(os.fstat(fd))
                    if (prepared != dict(expected, mode=0o400, ctime_ns=prepared['ctime_ns'])
                            or identity(os.stat(source.name, dir_fd=src, follow_symlinks=False)) != prepared):
                        raise ValueError('Source changed while restricting access')
                if rename(src, os.fsencode(source.name), dst, os.fsencode(dest.name), 1):  # RENAME_NOREPLACE
                    raise OSError(ctypes.get_errno(), 'Atomic move refused')
                if not os.path.samestat(os.fstat(fd), os.stat(dest.name, dir_fd=dst, follow_symlinks=False)):
                    raise ValueError('Moved file identity mismatch')
                if action.operation == 'restore':
                    os.fchmod(fd, 0o600)
                for handle in (fd, dst, src):
                    os.fsync(handle)
        finally:
            os.close(dst)
    finally:
        os.close(src)


def apply(store, identifier, fingerprint):
    policy = Policy(store)
    request = policy.get(identifier)
    if (request['state'] != 'approved' or request['expired'] or request['fingerprint'] != fingerprint
            or request['action']['parameters'].get('adapter') != 'owner_file_move'):
        raise ValueError('Fresh approved file move required')
    action = revalidate(store, Action(**request['action']))
    if action.fingerprint() != fingerprint:
        raise ValueError('File move changed')
    journal(store)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        check_controls(db)
        if not db.execute("""UPDATE action_requests SET state='consumed' WHERE id=? AND state='approved'
                AND expires_at>? AND action=? AND fingerprint=? AND level='restricted'""",
                (identifier, utcnow(), action.canonical(), fingerprint)).rowcount:
            raise ValueError('File move no longer authorized')
        db.execute("INSERT INTO file_moves VALUES (?,?,'applying',?)", (identifier, action.canonical(), utcnow()))
        Policy._audit(db, 'file_move_claimed', identifier)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        check_controls(db)
        if request['expires_at'] <= utcnow():
            raise ValueError('Approval expired before the move')
        if not db.execute("SELECT 1 FROM file_moves WHERE id=? AND phase='applying'", (identifier,)).fetchone():
            raise ValueError('Move already reconciled')
        move(action)
        return reconcile(db, identifier, action)


def reconcile(db, identifier, action):
    params = action.parameters
    dest = Path(params['destination'])
    phase = 'review_required'
    try:
        current = identity(dest.lstat())
        if (not os.path.lexists(action.target) and current['mode'] == int(params['destination_mode'], 8)
                and all(current[k] == params['identity'][k] for k in ('device','inode','size','uid','gid','mtime_ns'))):
            verify_file(dest, current, params['sha256'])
            phase = 'quarantined' if action.operation == 'quarantine' else 'restored'
    except (OSError, ValueError):
        pass
    if not db.execute("UPDATE file_moves SET phase=?,updated=? WHERE id=? AND phase='applying'",
                      (phase, utcnow(), identifier)).rowcount:
        raise ValueError('Move already reconciled')
    if phase == 'restored':
        db.execute("UPDATE file_moves SET phase='returned',updated=? WHERE id=?", (utcnow(), params['original']))
    result = dict(id=identifier, phase=phase)
    if phase == 'review_required':
        result['source_state'] = 'unknown'
        try:
            source = Path(action.target)
            current = identity(source.lstat())
            if all(current[k] == params['identity'][k] for k in ('device','inode','size','uid','gid','mtime_ns')):
                verify_file(source, current, params['sha256'])
                result['source_state'] = 'verified'
                result['source_mode'] = format(current['mode'], '04o')
        except (OSError, ValueError):
            pass
    Policy._audit(db, 'file_move_' + phase, identifier, result)
    return result


def inspect_moves(store):
    for row in journal(store):
        if row['phase'] == 'applying':
            with store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                reconcile(db, row['id'], Action(**row['action']))
    return journal(store)
