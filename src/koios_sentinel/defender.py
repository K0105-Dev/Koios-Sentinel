"""Index local Windows worker events without trusting file-supplied review fields."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import stat

from .review import unique_object, ReviewError


def decode(data, identifier):
    try:
        r = json.loads(data, object_pairs_hook=unique_object)
        if not isinstance(r, dict) or set(r) != {
                'schema_version', 'event_type', 'id', 'started_at', 'finished_at', 'scope',
                'attempt', 'severity', 'status', 'coverage', 'skipped', 'errors',
                'findings', 'exit_code', 'signature_age_hours'}:
            raise ValueError
        if r['schema_version'] != 2 or r['event_type'] != 'defender' or r['id'] != identifier:
            raise ValueError
        age = r['signature_age_hours']
        if age is not None and (type(age) not in (int, float) or not 0 <= age <= 1_000_000):
            raise ValueError
        if not re.fullmatch('[0-9a-f]{32}', identifier):
            raise ValueError
        for key in ('started_at', 'finished_at'):
            stamp = datetime.fromisoformat(r[key])
            if stamp.tzinfo is None:
                raise ValueError
            r[key] = stamp.astimezone(timezone.utc).isoformat()
        if r['started_at'] > r['finished_at'] or datetime.fromisoformat(r['finished_at']) > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise ValueError
        if not isinstance(r['scope'], list) or len(r['scope']) != 1 or not isinstance(r['scope'][0], str):
            raise ValueError
        folder = r['scope'][0]
        if not folder or not folder.isprintable():
            raise ValueError
        code, attempt = r['exit_code'], r['attempt']
        if type(code) is not int or type(attempt) is not int or attempt not in (1, 2):
            raise ValueError
        failed = code not in (0, 2)
        expected = 'urgent' if code == 2 or (failed and attempt == 2) else 'warning'
        if r['severity'] != expected or r['status'] != ('failed' if failed else 'incomplete'):
            raise ValueError
        coverage = {'unit': 'checks', 'discovered': 1, 'checked': int(code == 0)}
        if r['coverage'] != coverage:
            raise ValueError
        r['coverage'] = coverage
        if failed:
            if r['errors'] not in ([f'Defender exited with code {code}'], ['Defender command unavailable'],
                                   ['Defender scan timed out'], ['Scan interrupted']):
                raise ValueError
        elif r['errors'] != []:
            raise ValueError
        reason = 'Defender outcome ambiguous' if code == 2 else 'Per-file coverage and signature freshness unavailable'
        if code == 0 and age is not None:
            reason = 'Per-file coverage unavailable'
        if r['skipped'] != ([] if failed else [dict(path=folder, reason=reason)]):
            raise ValueError
        finding = dict(kind='review_required', summary='Defender requires review. A detection or scan error is possible.')
        if r['findings'] != ([finding] if code == 2 else []):
            raise ValueError
        r['limitations'] = ['Coverage counts Defender commands. File counts and signature freshness are unknown.']
        if age is not None:
            r['limitations'] = ['Coverage counts Defender commands. File counts are unknown.']
        return r
    except (ValueError, TypeError, OverflowError, RecursionError, ReviewError) as exc:
        raise ValueError('Invalid Defender event') from exc


def ingest(store, directory):
    summary = dict(imported=0, duplicates=0, rejected=0, expired=0)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    directory = Path(directory)
    if not directory.exists():
        return summary
    with os.scandir(directory) as entries:
        for entry in entries:
            if not re.fullmatch('[0-9a-f]{32}\\.json', entry.name):
                continue
            try:
                if not stat.S_ISREG(entry.stat(follow_symlinks=False).st_mode):
                    raise ValueError
                with open(entry.path, 'rb') as stream:
                    data = stream.read(65537)
                if len(data) > 65536:
                    raise ValueError
                report = decode(data, entry.name[:-5])
                if report['started_at'] < cutoff:
                    summary['expired'] += 1
                    continue
                with store.connect() as db:
                    db.execute('BEGIN IMMEDIATE')
                    old = db.execute('SELECT body FROM reports WHERE id=?', (report['id'],)).fetchone()
                    if old:
                        if json.loads(old[0]) != report:
                            raise ValueError
                        summary['duplicates'] += 1
                        continue
                    store.insert_report(db, report)
                summary['imported'] += 1
            except (OSError, ValueError):
                summary['rejected'] += 1
    store.prune()
    return summary
