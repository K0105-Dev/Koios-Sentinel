"""Exact-action approval records. No host mutation or OS authentication executor.

Caller-supplied labels never lower the minimum rule for a supported operation.
"""
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import sqlite3
import uuid

from .scanner import utcnow


CONTROLS = {'stop': ('emergency_stop', True), 'resume': ('emergency_stop', False),
            'maintenance_on': ('maintenance_mode', True), 'maintenance_off': ('maintenance_mode', False)}

OBSERVE = frozenset({'scan', 'inventory', 'diagnose', 'health_check'})
ROUTINE = frozenset({'refresh_discovery', 'reconnect_idle_client', 'install_update'})
RESTRICTED = frozenset({'quarantine', 'restore', 'refresh_definitions', 'restart_app'})
ADMIN = frozenset({'firewall_rule', 'protected_setting'})
SUPPORTED = OBSERVE | ROUTINE | RESTRICTED | ADMIN
LEVELS = ('autonomous', 'routine', 'restricted', 'administrative')


@dataclass(frozen=True)
class Action:
    operation: str
    target: str
    parameters: dict
    reason: str
    requires_elevation: bool = False
    update_class: str = 'unclassified'
    disruptive: bool = False
    reversible: bool = False

    def __post_init__(self):
        if self.operation not in SUPPORTED:
            raise ValueError('Unsupported operation')
        if not isinstance(self.target, str) or not self.target.strip():
            raise ValueError('An exact target is required')
        if not isinstance(self.reason, str) or not self.reason.strip():
            raise ValueError('A reason is required')
        if not isinstance(self.parameters, dict):
            raise ValueError('Parameters must be an object')
        for name in ('requires_elevation', 'disruptive', 'reversible'):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f'{name} must be a boolean')
        if self.update_class not in ('nonsecurity', 'security', 'mixed', 'unclassified'):
            raise ValueError('Unknown update classification')
        # Reject NaN/Infinity and values that cannot be represented in stored previews.
        json.dumps(asdict(self), allow_nan=False)

    def canonical(self):
        return json.dumps(asdict(self), sort_keys=True, separators=(',', ':'), allow_nan=False)

    def fingerprint(self):
        return hashlib.sha256(self.canonical().encode()).hexdigest()


def classify(action):
    level = 0
    reasons = []
    if action.operation in ROUTINE:
        level = 1
        reasons.append('Named routine operation requires an enabled owner policy')
    if action.operation in RESTRICTED or action.disruptive:
        level = max(level, 2)
        reasons.append('Explicit owner decision required')
    if action.operation == 'install_update' and action.update_class != 'nonsecurity':
        level = max(level, 2)
        reasons.append('Security, mixed and unclassified updates require review')
    if action.operation not in OBSERVE and not action.reversible:
        level = max(level, 2)
        reasons.append('No verified recovery plan: explicit review required')
    if action.operation in ADMIN or action.requires_elevation:
        level = 3
        reasons.append('Fresh OS authentication required for this exact action')
    return {'level': LEVELS[level], 'reasons': reasons}


class Policy:
    def __init__(self, store):
        self.store = store
        with store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS action_requests (
                    id TEXT PRIMARY KEY, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                    fingerprint TEXT NOT NULL, action TEXT NOT NULL, level TEXT NOT NULL,
                    state TEXT NOT NULL, decided_at TEXT);
                CREATE TABLE IF NOT EXISTS audit (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    time TEXT NOT NULL, event TEXT NOT NULL,
                    request_id TEXT, details TEXT NOT NULL);
            ''')

    @staticmethod
    def _audit(db, event, request_id=None, details=None):
        db.execute('INSERT INTO audit (time, event, request_id, details) VALUES (?, ?, ?, ?)',
                   (utcnow(), event, request_id, json.dumps(details or {})))

    def preview(self, action):
        decision = classify(action)
        holds = []
        file_move = (action.operation in ('quarantine', 'restore') and
                     action.parameters.get('adapter') == 'owner_file_move' and self.store.setting('vault_enabled', False))
        discovery = action.operation == 'refresh_discovery'
        grant = self.store.setting('discovery_refresh') if discovery else None
        approved_lookup = (discovery and grant and grant['fingerprint'] == action.fingerprint()
                           and grant['host'] == action.target and decision['level'] == 'routine')
        if action.operation not in OBSERVE:
            if self.store.setting('observation_mode', True) and not file_move and not approved_lookup:
                holds.append('Observation mode blocks changes')
            if self.store.setting('maintenance_mode', False):
                holds.append('Maintenance mode blocks changes')
        if self.store.setting('emergency_stop', False):
            holds.append('Emergency stop blocks new work')
        if file_move:
            holds.append('Separate approval and explicit vault apply required')
        elif discovery:
            if not approved_lookup:
                holds.append('Enable this exact hostname after seven observation days')
        elif action.operation not in OBSERVE:
            holds.append('No live action executor is installed')
        return {**decision, 'action': asdict(action), 'fingerprint': action.fingerprint(),
                'holds': holds, 'executable': False}

    def request(self, action, ttl_seconds=300, *, review_guard=None):
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 900:
            raise ValueError('Approval expiry must be between 1 and 900 seconds')
        now = datetime.now(timezone.utc)
        request_id = str(uuid.uuid4())
        preview = self.preview(action)
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if review_guard is not None:
                if review_guard():
                    raise ValueError('Owner controls interrupted the review. Preview again.')
                if db.execute("SELECT 1 FROM action_requests WHERE fingerprint=? AND state='pending' AND expires_at>?",
                              (action.fingerprint(), utcnow())).fetchone():
                    raise ValueError('This plan is already queued. See Activity log.')
            db.execute('INSERT INTO action_requests VALUES (?, ?, ?, ?, ?, ?, ?, NULL)',
                       (request_id, now.isoformat(), (now + timedelta(seconds=ttl_seconds)).isoformat(),
                        action.fingerprint(), action.canonical(), preview['level'], 'pending'))
            self._audit(db, 'action_proposed', request_id, preview)
        return self.get(request_id)

    def get(self, request_id):
        with self.store.connect() as db:
            db.row_factory = sqlite3.Row
            row = db.execute('SELECT * FROM action_requests WHERE id = ?', (request_id,)).fetchone()
        if row is None:
            raise ValueError('Action request not found')
        result = dict(row)
        result['action'] = json.loads(result['action'])
        result['expired'] = result['expires_at'] <= utcnow()
        return result

    def decide(self, request_id, fingerprint, approve):
        """Record a decision for the displayed preview, never an execution grant."""
        if type(approve) is not bool:
            raise ValueError('An explicit approve/deny decision is required')
        interrupted = self.scan_controls()
        preview = self.get(request_id)
        action = Action(**preview['action'])
        verified = action.fingerprint() == preview['fingerprint'] and classify(action)['level'] == preview['level']
        if (approve and verified and not interrupted() and preview['state'] == 'pending' and not preview['expired']
                and fingerprint == preview['fingerprint'] and (action.operation, action.parameters.get('adapter')) in (
                    ('install_update', 'apt_simulation'), ('install_update', 'flatpak_review'),
                    ('refresh_definitions', 'clamav_definition_review'),
                    ('quarantine', 'clamav_quarantine_review'), ('quarantine', 'owner_file_move'),
                    ('restore', 'owner_file_move'))):
            from .updates import apt_preview, definition_preview
            try:
                if action.parameters.get('adapter') == 'owner_file_move':
                    from .vault import revalidate
                    current = revalidate(self.store, action)
                elif action.parameters.get('adapter') == 'flatpak_review':
                    from .updates import flatpak_preview
                    current = flatpak_preview(self.store, action.parameters.get('report_id'),
                                              action.parameters.get('installation'), action.target)
                elif action.operation == 'quarantine':
                    from .quarantine import quarantine_preview
                    current = quarantine_preview(self.store, action.parameters.get('report_id'),
                                                 action.parameters.get('finding'))
                else:
                    current = apt_preview(action.target) if action.operation == 'install_update' else definition_preview()
                verified = current.fingerprint() == fingerprint
            except (OSError, ValueError):
                verified = False
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT fingerprint, expires_at, state, action, level FROM action_requests WHERE id = ?',
                             (request_id,)).fetchone()
            if row is None:
                raise ValueError('Action request not found')
            if row[0] != fingerprint:
                raise ValueError('Action details changed; a new preview is required')
            if row[2] != 'pending':
                raise ValueError('This request already has a decision')
            now = utcnow()
            if row[1] <= now:
                state = 'expired'
            elif not approve:
                state = 'denied'
            elif not verified or row[3] != action.canonical() or row[4] != preview['level']:
                state = 'invalidated'
            elif interrupted():
                state = 'cancelled'
            else:
                state = 'approved'
            db.execute('UPDATE action_requests SET state = ?, decided_at = ? WHERE id = ?',
                       (state, now, request_id))
            self._audit(db, 'action_' + state, request_id)
        return self.get(request_id)

    # Review-only decisions are final. Only an unused vault approval is revocable.
    _open = """(state='pending' OR (state='approved'
        AND json_extract(action,'$.parameters.adapter')='owner_file_move'
        AND json_extract(action,'$.operation') IN ('quarantine','restore')))"""

    def expire_requests(self):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            now = utcnow()
            rows = db.execute(f'SELECT id,state FROM action_requests WHERE {self._open} AND expires_at<=?',
                              (now,)).fetchall()
            for identifier, state in rows:
                db.execute("""UPDATE action_requests SET state='expired',decided_at=coalesce(decided_at,?)
                              WHERE id=?""", (now, identifier))
                self._audit(db, 'action_expired', identifier, {'previous': state})
        return len(rows)

    def open_requests(self, page=1):
        if type(page) is not int or not 1 <= page <= 10**8:
            raise ValueError('Invalid request page')
        size = 20
        with self.store.connect() as db:
            db.row_factory = sqlite3.Row
            db.execute('BEGIN')
            now = utcnow()
            where = f'FROM action_requests WHERE {self._open} AND expires_at>?'
            count = db.execute('SELECT count(*) ' + where, (now,)).fetchone()[0]
            pages = max(1, (count + size - 1) // size)
            page = min(page, pages)
            rows = db.execute('SELECT * ' + where + ' ORDER BY expires_at,id LIMIT ? OFFSET ?',
                              (now, size, (page - 1) * size))
            items = [dict(row) | {'action': json.loads(row['action'])} for row in rows]
        return dict(items=items, total=count, page=page, pages=pages)

    def revoke_move(self, identifier, fingerprint):
        """Compete with the worker's atomic claim. Never undo a consumed action."""
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            now = utcnow()
            changed = db.execute(f"""UPDATE action_requests SET state='revoked'
                WHERE id=? AND fingerprint=? AND state='approved' AND expires_at>? AND {self._open}""",
                (identifier, fingerprint, now)).rowcount
            if not changed:
                raise ValueError('No matching unused file move approval. Refresh the activity log.')
            self._audit(db, 'action_revoked', identifier)
        return {'state': 'revoked'}

    def control_snapshot(self):
        """Read flags and pause identifiers in one SQLite snapshot."""
        with self.store.connect() as db:
            rows = dict(db.execute("""SELECT key, value FROM settings WHERE key IN
                ('emergency_stop','maintenance_mode','emergency_stop_epoch','maintenance_mode_epoch')"""))
        return {key: json.loads(value) for key, value in rows.items()}

    def scan_controls(self):
        """Keep a stop effective for an existing run even after a quick resume."""
        controls = ('emergency_stop', 'maintenance_mode')
        initial = self.control_snapshot()
        def reason():
            current = self.control_snapshot()
            for key in controls:
                epoch = key + '_epoch'
                if (initial.get(key) or current.get(key)
                        or initial.get(epoch) != current.get(epoch)):
                    return key
            return None
        return reason

    @staticmethod
    def cancel_reviews(db):
        # The base schema predates leases. Changing state invalidates old
        # callbacks even if the user immediately resumes and claims again.
        db.execute("UPDATE reviews SET state = 'pending' WHERE state = 'reviewing'")

    def control(self, name, enabled, *, expected_epoch=None):
        if name not in ('emergency_stop', 'maintenance_mode') or type(enabled) is not bool:
            raise ValueError('Unsupported control')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if expected_epoch is not None:
                rows = dict(db.execute('SELECT key, value FROM settings WHERE key IN (?, ?)', (name, name + '_epoch')))
                epoch = json.loads(rows.get(name + '_epoch', '"legacy"'))
                if enabled or rows.get(name) != 'true' or epoch != expected_epoch:
                    raise ValueError('Pause state changed. Refresh before resuming.')
            db.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)', (name, json.dumps(enabled)))
            if enabled:
                self.cancel_reviews(db)
                db.execute('INSERT OR REPLACE INTO settings VALUES (?, ?)',
                           (name + '_epoch', json.dumps(str(uuid.uuid4()))))
            if name == 'emergency_stop' and enabled:
                db.execute("UPDATE action_requests SET state = 'cancelled', decided_at = ? WHERE state IN ('pending', 'approved')", (utcnow(),))
            self._audit(db, name, details={'enabled': enabled})

    def history(self, limit=100):
        with self.store.connect() as db:
            db.row_factory = sqlite3.Row
            return [dict(row) | {'details': json.loads(row['details'])} for row in db.execute(
                'SELECT * FROM audit ORDER BY sequence DESC LIMIT ?', (limit,))]

    def prune(self, days=30):
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        with self.store.connect() as db:
            db.execute('DELETE FROM action_requests WHERE created_at < ?', (cutoff,))
            db.execute('DELETE FROM audit WHERE time < ?', (cutoff,))
