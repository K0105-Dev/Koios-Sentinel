"""One named, owner-enabled local discovery lookup per incident."""
from datetime import date, timedelta
import ipaddress
import json
import re
import uuid

from .pilot import pilot
from .policy import Action, Policy
from .scanner import utcnow
from .system_snapshot import command


def action(host):
    if not isinstance(host, str) or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.local', host):
        raise ValueError('Choose one lowercase hostname ending in .local')
    return Action('refresh_discovery', host, dict(adapter='avahi_ipv4', attempts=2,
        risk='The hostname may be visible to other devices on the local network.',
        recovery='No settings change. A resolver cache entry may remain until it expires.'),
        'Retry IPv4 name resolution after a matching discovery failure', reversible=True)


def configure(store, host):
    policy = Policy(store)
    grant = None
    if host is not None:
        request = action(host)
        if pilot(store, date.today() - timedelta(days=1))['observed_days'] != 7:
            raise ValueError('Seven prior local days of usable daily scans are required')
        grant = dict(host=host, fingerprint=request.fingerprint(), generation=str(uuid.uuid4()))
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if grant and paused(db):
            raise ValueError('End emergency stop and maintenance before enabling discovery')
        db.execute("INSERT OR REPLACE INTO settings VALUES ('discovery_refresh',?)", (json.dumps(grant),))
        policy._audit(db, 'discovery_policy', details={'enabled': bool(grant), 'host': host})
    return {'enabled': bool(grant), 'host': host}


def paused(db):
    return db.execute("""SELECT 1 FROM settings WHERE key IN ('maintenance_mode','emergency_stop')
                         AND value!='false'""").fetchone() is not None


def lookup(host, runner):
    result = runner(['/usr/bin/avahi-resolve-host-name', '-4', host], timeout=5)
    if not result['ok']:
        return 'unavailable'
    parts = result['text'].split()
    if len(parts) != 2 or parts[0].lower().removesuffix('.') != host:
        return 'unverified'
    try:
        address = ipaddress.IPv4Address(parts[1])
    except ValueError:
        return 'unverified'
    if address.is_loopback or address.is_multicast or address.is_unspecified or address.is_reserved:
        return 'unverified'
    return 'resolved'


def refresh(store, report, runner=None):
    runner = runner or command
    remote_printing = report['application'] == 'Printing' and report['evidence'].get('mapped_network_exit')
    if report['symptom'] != 'discovery' or not (
            remote_printing or report['application'] in ('File sharing', 'Other device')):
        return
    grant = store.setting('discovery_refresh')
    if not grant or grant['host'] != report['dependency']:
        return
    request = action(grant['host'])
    policy = Policy(store)
    decision = policy.preview(request)
    if decision['holds']:
        return
    if grant['fingerprint'] != request.fingerprint() or decision['level'] != 'routine':
        return
    controls = policy.scan_controls()
    key = (report['incident_id'], request.target)
    with store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if paused(db):
            return
        claimed = db.execute("""INSERT OR IGNORE INTO discovery_runs
            (incident,host,report,state,attempts,updated) VALUES (?,?,?,'unconfirmed',0,?)""",
            (*key, report['id'], utcnow())).rowcount
        if not claimed:
            return
        policy._audit(db, 'discovery_claimed', details=dict(report_id=report['id'],
                      policy=decision, fingerprint=request.fingerprint(), target=request.target))
    for attempt in (1, 2):
        with store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            current = db.execute("SELECT value FROM settings WHERE key='discovery_refresh'").fetchone()
            if not current or json.loads(current[0]) != grant or paused(db) or controls():
                db.execute("UPDATE discovery_runs SET state='cancelled', updated=? WHERE incident=? AND host=?",
                           (utcnow(), *key))
                policy._audit(db, 'discovery_cancelled', details=dict(report_id=report['id']))
                return
            db.execute('UPDATE discovery_runs SET attempts=?,updated=? WHERE incident=? AND host=?',
                       (attempt, utcnow(), *key))
        outcome = lookup(request.target, runner)
        final = outcome != 'unavailable' or attempt == 2
        with store.connect() as db:
            policy._audit(db, 'discovery_checked', details=dict(report_id=report['id'], attempt=attempt, result=outcome))
            if final:
                db.execute('UPDATE discovery_runs SET state=?,updated=? WHERE incident=? AND host=?',
                           (outcome, utcnow(), *key))
                return
