"""Offline status exchange. Imported observations have no action authority."""
from datetime import datetime, timedelta, timezone
import json
import re

KEYS = {'schema', 'alias', 'checked_at', 'emergency_stop', 'maintenance_mode',
        'outstanding', 'last_scan', 'scan_status'}


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate snapshot field')
    return result


def timestamp(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError('Invalid snapshot time')
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            raise ValueError
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError('Invalid snapshot time') from None


def validate(item, now):
    if not isinstance(item, dict) or set(item) != KEYS or item['schema'] != 'koios-status-1':
        raise ValueError('Choose a Koios status file')
    if not isinstance(item['alias'], str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,31}', item['alias']):
        raise ValueError('Use a short alias with letters, digits, underscores or hyphens')
    checked = timestamp(item['checked_at'])
    if not now - timedelta(days=30) <= checked <= now + timedelta(minutes=5):
        raise ValueError('Check-in is expired or in the future')
    if (type(item['outstanding']) is not int or not 0 <= item['outstanding'] <= 10**9
            or any(type(item[k]) is not bool for k in ('emergency_stop', 'maintenance_mode'))):
        raise ValueError('Invalid device state')
    if item['scan_status'] not in (None, 'failed', 'incomplete', 'completed'):
        raise ValueError('Invalid scan status')
    last = item['last_scan']
    if (last is None) != (item['scan_status'] is None) or (last is not None and timestamp(last) > checked):
        raise ValueError('Invalid scan history')
    return dict(item, checked_at=checked.isoformat(), last_scan=timestamp(last).isoformat() if last else None)


def snapshot(store, alias, defender_state=None):
    with store.connect() as db:
        db.execute('BEGIN')
        flags = dict(db.execute("SELECT key, value FROM settings WHERE key IN ('emergency_stop','maintenance_mode')"))
        count = db.execute("SELECT count(*) FROM reviews WHERE state!='reviewed'").fetchone()[0]
        row = db.execute("""SELECT started_at,status FROM reports
            WHERE json_extract(body,'$.event_type') IN ('scan','defender')
            ORDER BY started_at DESC LIMIT 1""").fetchone()
        now = datetime.now(timezone.utc)
    stopped = ((defender_state / 'stopped').exists() if defender_state is not None
               else flags.get('emergency_stop') == 'true')
    return validate(dict(schema='koios-status-1', alias=alias, checked_at=now.isoformat(),
                         emergency_stop=stopped, maintenance_mode=flags.get('maintenance_mode') == 'true',
                         outstanding=count, last_scan=row[0] if row else None, scan_status=row[1] if row else None), now)


def devices(store, *, incoming=None, forget=None):
    now = datetime.now(timezone.utc)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('''CREATE TABLE IF NOT EXISTS device_snapshots (
            alias TEXT PRIMARY KEY COLLATE NOCASE, checked_at TEXT NOT NULL, body TEXT NOT NULL)''')
        db.execute('DELETE FROM device_snapshots WHERE checked_at < ?', ((now - timedelta(days=30)).isoformat(),))
        if incoming is not None:
            item = validate(incoming, now)
            previous = db.execute('SELECT checked_at FROM device_snapshots WHERE alias=?', (item['alias'],)).fetchone()
            if previous and timestamp(previous[0]) >= timestamp(item['checked_at']):
                raise ValueError('This alias already has an equal or newer check-in')
            if not previous and db.execute('SELECT count(*) FROM device_snapshots').fetchone()[0] >= 32:
                raise ValueError('Forget a device before adding another')
            db.execute('INSERT OR REPLACE INTO device_snapshots VALUES (?,?,?)',
                       (item['alias'], item['checked_at'], json.dumps(item)))
        if forget is not None:
            if not isinstance(forget, str):
                raise ValueError('Choose an alias to forget')
            db.execute('DELETE FROM device_snapshots WHERE alias=?', (forget,))
        return [json.loads(row[0]) for row in db.execute('SELECT body FROM device_snapshots ORDER BY alias')]
