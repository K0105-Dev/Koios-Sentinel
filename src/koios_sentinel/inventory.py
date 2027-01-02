"""Read package metadata without installing software."""
from datetime import datetime
import json
from pathlib import Path
import re
import time

from .events import new_report, finish_report
from .system_snapshot import command
from .scanner import signature_info


def definitions(runner=command):
    result = runner(['/usr/bin/clamscan', '--version'])
    if not result['ok'] or not re.fullmatch(r'ClamAV [^/\s]+/\d+/[^\r\n]{1,80}', result['text'].strip()):
        raise ValueError('ClamAV definition version unavailable')
    return signature_info(result['text'])


def dpkg_issues(runner=command):
    result = runner(['/usr/bin/dpkg-query', '-W', '-f=${binary:Package}\\t${Version}\\t${Status}\\n'])
    if not result['ok'] or not result['text'].strip():
        raise ValueError('Package configuration status unavailable')
    issues = []
    for line in result['text'].splitlines():
        fields = line.split('\t')
        if len(fields) != 3 or not fields[0]:
            raise ValueError('Unrecognized package status')
        name, version, status = fields
        parts = status.split()
        if (len(parts) != 3 or parts[0] not in ('unknown', 'install', 'hold', 'deinstall', 'purge')
                or parts[1] not in ('ok', 'reinstreq')
                or parts[2] not in ('not-installed', 'config-files', 'installed', 'half-installed',
                                    'unpacked', 'half-configured', 'triggers-awaited', 'triggers-pending')):
            raise ValueError('Unrecognized package status')
        if parts[1] == 'reinstreq' or parts[2] not in ('not-installed', 'config-files', 'installed'):
            issues.append(dict(name=name, version=version or None, state=parts[2],
                               reinstall_required=parts[1] == 'reinstreq'))
    return issues


def apt_rows(text):
    lines = text.splitlines()
    if not lines or not lines[0].startswith('Listing') or len(lines) == 1:
        raise ValueError
    for line in lines[1:]:
        match = re.fullmatch(r'([^/ ]+)/\S+\s+(\S+)\s+(\S+)\s+\[installed(.*?)\]', line)
        if not match:
            raise ValueError
        name, version, arch, flags = match.groups()
        entry = dict(name=name, version=version, architecture=arch, state='no_cached_offer')
        for flag in flags.split(','):
            if flag in ('', 'automatic'):
                continue
            if flag == 'local':
                entry['state'] = 'updater_unverified'
            elif re.fullmatch(r'upgradable to: \S+', flag):
                entry.update(state='review_required', candidate=flag.split()[-1],
                             classification='unclassified', restart='unknown')
            else:
                raise ValueError
        yield entry


def snap_rows(text):
    lines = text.splitlines()
    if not lines or lines[0].split()[:3] != ['Name', 'Version', 'Rev']:
        raise ValueError
    for line in lines[1:]:
        fields = line.split()
        if len(fields) != 6:
            raise ValueError
        yield dict(name=fields[0], version=fields[1], revision=fields[2], state='update_unknown')


def snap_offers(text, installed):
    """Reject partial or ambiguous output before changing any installed rows."""
    if text.strip() == 'All snaps up to date.':
        return {}
    lines = text.strip().splitlines()
    if len(lines) < 2 or lines[0].split() != ['Name', 'Version', 'Rev', 'Size', 'Publisher', 'Notes']:
        raise ValueError
    known = {row['name']: row['revision'] for row in installed}
    if len(known) != len(installed):
        raise ValueError
    offers = {}
    for line in lines[1:]:
        name, version, revision, size, publisher, notes = line.split()
        if (name not in known or name in offers or known[name] == revision
                or not re.fullmatch('[0-9]+', revision)):
            raise ValueError
        offers[name] = (version, revision)
    return offers


def check_snap_offers(store, report, runner):
    from .policy import Policy
    paused = Policy(store).scan_controls()
    if paused():
        raise InterruptedError('Inventory paused by local controls')
    report['scope'].append('snap_offers')
    report['coverage']['discovered'] += 1
    # snap writes the explicit no-updates message to stderr on some versions.
    result = runner(['/usr/bin/snap', 'refresh', '--list'], merge_errors=True)
    if paused():
        raise InterruptedError('Inventory paused by local controls')
    rows = report['packages']['snap']
    try:
        if not result['ok'] or store.setting('snap_checks', False) is not True:
            raise ValueError
        offers = snap_offers(result['text'], rows)
    except ValueError:
        report['skipped'].append(dict(path='snap_offers', reason='Snap offers unavailable or unrecognized'))
        return
    report['coverage']['checked'] += 1
    report['snap_offer_count'] = len(offers)
    counts = report['package_counts']
    counts['snap_no_offer'] = 0
    for row in rows:
        offer = offers.get(row['name'])
        if offer:
            row.update(state='review_required', candidate=offer[0], candidate_revision=offer[1],
                       classification='unclassified', restart='unknown')
        else:
            row['state'] = 'snap_no_offer'
        counts['update_unknown'] -= 1
        counts[row['state']] += 1


def snap_changes(text):
    """Keep structured local evidence only. Summaries may contain private paths."""
    lines = text.strip().splitlines()
    if not lines or lines[0].split() != ['ID', 'Status', 'Spawn', 'Ready', 'Summary']:
        raise ValueError
    changes = []
    for line in lines[1:]:
        identifier, status, started, ready, summary = line.split(None, 4)
        if not re.fullmatch('[0-9]{1,18}', identifier) or not re.fullmatch('[A-Za-z]{1,24}', status):
            raise ValueError
        for stamp in [started] + ([] if ready == '-' else [ready]):
            if datetime.fromisoformat(stamp).tzinfo is None:
                raise ValueError
        kind = {'Auto-refresh': 'Automatic refresh', 'Refresh': 'Refresh'}.get(
            summary.split()[0], 'Other change')
        changes.append(dict(id=identifier, kind=kind, status=status, started=started,
                            ready=None if ready == '-' else ready))
    return changes


def flatpak_rows(text):
    for line in text.splitlines():
        name, version, branch, installation, arch, origin, active = line.split('\t')
        if not name or not installation:
            raise ValueError
        yield dict(name=name, version=version or None, branch=branch,
                   installation=installation, arch=arch, origin=origin, state='update_unknown',
                   active_commit=active if re.fullmatch('[0-9a-f]{12,64}', active) else None)


def flatpak_details(store, runner):
    """Bound extra probes across both installations and honor mid-run opt-out."""
    from .policy import Policy
    paused = Policy(store).scan_controls()
    remaining = {'info': 32, 'remote-info': 8}
    remaining_time = 10.0
    cache = {}

    def probe(row, remote=False):
        nonlocal remaining_time
        kind = 'remote-info' if remote else 'info'
        prefix = row.get('candidate_commit' if remote else 'active_commit')
        origin = row['origin']
        parts = (row['name'], row['arch'], row['branch'])
        if (not prefix or row['installation'] not in ('user', 'system') or
                not all(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*', v) for v in (*parts, origin))):
            return None
        ref = '/'.join(parts)
        key = (kind, row['installation'], ref, origin, prefix)
        if key in cache:
            return cache[key]
        if paused():
            raise InterruptedError('Inventory paused by local controls')
        if remaining_time < 0.1 or remaining[kind] == 0 or (remote and store.setting('flatpak_checks', False) is not True):
            return None
        remaining[kind] -= 1
        argv = ['/usr/bin/flatpak', kind, '--' + row['installation'], '--show-ref', '--show-commit']
        argv.extend(['--', origin, ref] if remote else ['--show-origin', '--', ref])
        start = time.monotonic()
        result = runner(argv, merge_errors=True, timeout=min(3, remaining_time))
        remaining_time -= time.monotonic() - start
        if paused():
            raise InterruptedError('Inventory paused by local controls')
        if not result['ok'] or (remote and store.setting('flatpak_checks', False) is not True):
            return None
        fields = result['text'].split()
        if (len(fields) != (2 if remote else 3) or fields[0] not in ('app/' + ref, 'runtime/' + ref)
                or (not remote and fields[1] != origin) or not fields[-1].startswith(prefix)
                or not re.fullmatch('[0-9a-f]{64}', fields[-1])):
            return None
        cache[key] = fields[0], fields[-1]
        return cache[key]
    return probe


def check_flatpak_offers(store, report, runner, probe):
    from .policy import Policy
    paused = Policy(store).scan_controls()
    rows = report['packages']['flatpak']
    counts = report['package_counts']
    report['limitations'].append('Flatpak offers depend on available remote metadata. Freshness is unknown.')
    for installation in sorted({row['installation'] for row in rows}):
        if paused():
            raise InterruptedError('Inventory paused by local controls')
        scope = 'flatpak_offers_' + installation
        report['scope'].append(scope)
        report['coverage']['discovered'] += 1
        group = [row for row in rows if row['installation'] == installation]
        try:
            if installation not in ('user', 'system') or store.setting('flatpak_checks', False) is not True:
                raise ValueError
            known = {(r['name'], r['arch'], r['branch'], r['origin']): r for r in group}
            if len(known) != len(group) or any(not all(key) for key in known):
                raise ValueError
            result = runner(['/usr/bin/flatpak', 'remote-ls', '--' + installation, '--updates', '--all',
                             '--columns=application,arch,branch,origin,commit'], merge_errors=True)
            if paused():
                raise InterruptedError('Inventory paused by local controls')
            if not result['ok'] or store.setting('flatpak_checks', False) is not True:
                raise ValueError
            offers = {}
            for line in result['text'].splitlines():
                *fields, commit = line.split('\t')
                key = tuple(fields)
                if key not in known or key in offers or not re.fullmatch('[0-9a-f]{12,64}', commit):
                    raise ValueError
                offers[key] = commit
        except ValueError:
            report['skipped'].append(dict(path=scope, reason='Flatpak offers unavailable or unrecognized'))
            continue
        report['coverage']['checked'] += 1
        report.setdefault('flatpak_checked', {})[installation] = True
        for key, row in known.items():
            if key in offers:
                row.update(state='review_required', candidate_commit=offers[key],
                           classification='unclassified', restart='unknown')
                local = probe(row)
                remote = probe(row, remote=True) if local else None
                if local and remote and local[0] == remote[0]:
                    row.update(flatpak_ref=local[0], active_commit=local[1], candidate_commit=remote[1])
            else:
                row['state'] = 'flatpak_no_offer'
            counts['update_unknown'] -= 1
            counts[row['state']] = counts.get(row['state'], 0) + 1


BACKENDS = {
    'apt': (['apt', 'list', '--installed'], apt_rows),
    'snap': (['snap', 'list'], snap_rows),
    'flatpak': (['flatpak', 'list', '--all', '--columns=application,version,branch,installation,arch,origin,active'], flatpak_rows),
}


def offer_outcomes(previous, installed):
    """Compare observations only. An exact version does not prove updater success."""
    current = {}
    for row in installed:
        key = row['name'], row.get('architecture')
        current[key] = row if key not in current else None
    outcomes = []
    for offer in previous:
        if offer['state'] != 'review_required':
            continue
        key = offer['name'], offer.get('architecture')
        row = current.get(key)
        candidate = offer['candidate'], offer.get('candidate_revision')
        observed = (row['version'], row.get('revision')) if row else (None, None)
        if key not in current:
            state = 'not_listed'
        elif row is None:
            state = 'ambiguous'
        elif observed == candidate:
            state = 'matched'
        elif observed == (offer['version'], offer.get('revision')):
            state = 'unchanged'
        else:
            state = 'different'
        outcomes.append(dict(name=key[0], architecture=key[1], state=state,
                             offered=candidate[0], offered_revision=candidate[1],
                             installed=observed[0], installed_revision=observed[1]))
    return outcomes


def flatpak_outcomes(previous, installed, probe):
    def identity(row):
        return tuple(row[field] for field in ('name', 'installation', 'origin', 'arch', 'branch'))

    current = {}
    for row in installed:
        key = identity(row)
        current[key] = row if key not in current else None
    outcomes = []
    for offer in previous:
        if offer['state'] != 'review_required':
            continue
        key = identity(offer)
        active = (current.get(key) or {}).get('active_commit')
        candidate = offer['candidate_commit']
        if active and offer.get('flatpak_ref'):
            local = probe(current[key])
            active = local[1] if local and local[0] == offer['flatpak_ref'] else None
        if key not in current:
            state = 'not_listed'
        elif not active or len(active) != len(candidate):
            state = 'unverified'
        elif active == candidate:
            state = 'matched' if len(active) == 64 else 'prefix_match'
        elif active == offer.get('active_commit'):
            state = 'unchanged'
        else:
            state = 'different'
        outcomes.append(dict(name=offer['name'], architecture=offer['arch'], branch=offer['branch'],
                             origin=offer['origin'], state=state, offered=candidate, installed=active))
    return outcomes


def compare_flatpak(store, report, probe):
    installed = report['packages']['flatpak']
    with store.connect() as db:
        for installation in ('user', 'system'):
            previous = db.execute("""SELECT started_at, json_extract(body, '$.packages.flatpak')
                FROM reports WHERE json_extract(body,'$.event_type')='inventory'
                AND json_extract(body, ?) = 1 AND started_at < ?
                ORDER BY started_at DESC, rowid DESC LIMIT 1""",
                ('$.flatpak_checked.' + installation, report['started_at'])).fetchone()
            if previous:
                prior = [r for r in json.loads(previous[1]) if r['installation'] == installation]
                outcomes = flatpak_outcomes(prior, installed, probe)
                if outcomes:
                    report.setdefault('offer_outcomes', {})['flatpak_' + installation] = dict(
                        previous=previous[0], rows=outcomes)


def compare_offers(store, report, probe):
    if 'flatpak' in report['packages']:
        compare_flatpak(store, report, probe)
    for backend in ('apt', 'snap'):
        rows = report['packages'].get(backend)
        if rows is None:
            continue
        path = '$.packages.' + backend
        with store.connect() as db:
            previous = db.execute("""SELECT started_at, json_extract(body, ?)
                FROM reports WHERE json_extract(body,'$.event_type')='inventory'
                AND json_type(body, ?)='array' AND started_at < ?
                AND (?='apt' OR json_type(body,'$.snap_offer_count')='integer')
                ORDER BY started_at DESC, rowid DESC LIMIT 1""",
                (path, path, report['started_at'], backend)).fetchone()
        if not previous:
            continue
        prior = json.loads(previous[1])
        outcomes = offer_outcomes(prior, rows)
        if outcomes:
            report.setdefault('offer_outcomes', {})[backend] = dict(previous=previous[0], rows=outcomes)
        if backend == 'apt':
            known = {(p['name'], p.get('architecture'), p['version'], p.get('candidate'))
                     for p in prior if p['state'] == 'review_required'}
            changed = 0
            for row in rows:
                if row['state'] == 'review_required':
                    row['changed_offer'] = (row['name'], row['architecture'], row['version'], row['candidate']) not in known
                    changed += int(row['changed_offer'])
            report['offer_comparison'] = dict(previous=previous[0], changed=changed)


def review_summary(store):
    """Keep review work visible even when newer events fill the history page."""
    with store.connect() as db:
        row = db.execute("""SELECT body FROM reports WHERE json_extract(body,'$.event_type')='inventory'
            ORDER BY started_at DESC, rowid DESC LIMIT 1""").fetchone()
    if not row:
        return None
    report = json.loads(row[0])
    return dict(id=report['id'], collected=report['started_at'],
                offers=sum(p['state'] == 'review_required' for p in report['packages']['apt'])
                if 'apt' in report['packages'] else None, snap_offers=report.get('snap_offer_count'),
                changed=report.get('offer_comparison', {}).get('changed'),
                stale=(report.get('definitions') or {}).get('stale'),
                issues=len(report['dpkg_issues']) if report.get('dpkg_issues') is not None else None,
                restart=report.get('restart'), gaps=len(report['skipped']))


def collect(store, runner=command, marker=Path('/run/reboot-required')):
    report = new_report('inventory', [*BACKENDS, 'dpkg', 'clamav'], 'checks')
    report['coverage']['discovered'] = len(report['scope'])
    report['packages'] = {}
    counts = dict(installed=0, review_required=0, updater_unverified=0,
                  update_unknown=0, no_cached_offer=0)
    report['package_counts'] = counts
    report['limitations'] = ['APT uses cached metadata. Repository freshness is unknown.',
                             'A missing reboot marker cannot rule out pending restarts.']
    probe = flatpak_details(store, runner)
    for backend, (argv, parser) in BACKENDS.items():
        if any(store.setting(key, False) for key in ('emergency_stop', 'maintenance_mode')):
            raise InterruptedError('Inventory paused by local controls')
        result = runner(argv)
        try:
            if not result['ok']:
                raise ValueError
            rows = list(parser(result['text']))
        except ValueError:
            report['skipped'].append(dict(path=backend, reason='Inventory unavailable or unrecognized'))
            continue
        report['packages'][backend] = rows
        report['coverage']['checked'] += 1
        for row in rows:
            counts['installed'] += 1
            counts[row['state']] += 1
        if backend == 'snap' and rows and store.setting('snap_checks', False) is True:
            check_snap_offers(store, report, runner)
        elif backend == 'flatpak' and rows and store.setting('flatpak_checks', False) is True:
            check_flatpak_offers(store, report, runner, probe)
        elif backend != 'apt' and rows:
            report['skipped'].append(dict(path=backend, reason='Installed versions only. Update availability unknown.'))
    if report['packages'].get('snap'):
        if any(store.setting(key, False) for key in ('emergency_stop', 'maintenance_mode')):
            raise InterruptedError('Inventory paused by local controls')
        report['scope'].append('snap_changes')
        report['coverage']['discovered'] += 1
        history = runner(['snap', 'changes', '--abs-time'])
        try:
            if not history['ok']:
                raise ValueError
            changes = snap_changes(history['text'])
        except ValueError:
            report['skipped'].append(dict(path='snap_changes', reason='Snap history unavailable or unrecognized'))
        else:
            report['snap_changes'] = changes
            report['coverage']['checked'] += 1
            failures = sum(row['status'] == 'Error' for row in changes)
            if failures:
                report['findings'].append(dict(kind='snap_error',
                    summary=f'Snap history contains {failures} failed changes. Check later attempts.'))
    if not report['coverage']['checked']:
        report['errors'].append('No supported package inventory was available')
    if any(store.setting(key, False) for key in ('emergency_stop', 'maintenance_mode')):
        raise InterruptedError('Inventory paused by local controls')
    try:
        issues = dpkg_issues(runner)
    except ValueError as exc:
        report['dpkg_issues'] = None
        report['skipped'].append(dict(path='dpkg', reason=str(exc)))
    else:
        report['dpkg_issues'] = issues
        report['coverage']['checked'] += 1
        if issues:
            report['findings'].append(dict(kind='package_state',
                summary=f'{len(issues)} Debian package records need configuration review'))
    if any(store.setting(key, False) for key in ('emergency_stop', 'maintenance_mode')):
        raise InterruptedError('Inventory paused by local controls')
    report['definitions'] = None
    try:
        info = report['definitions'] = definitions(runner)
        if info['stale'] is None:
            raise ValueError('ClamAV definition age unknown')
        report['coverage']['checked'] += 1
        if info['stale']:
            report['findings'].append(dict(kind='stale_definitions',
                summary='ClamAV definitions are older than 48 hours. Review a refresh.'))
    except ValueError as exc:
        report['skipped'].append(dict(path='clamav', reason=str(exc)))
    report['skipped'].append(dict(path='other software', reason='Standalone applications and other package managers are outside this inventory'))
    report['restart'] = 'requested' if marker.is_file() else 'unknown'
    for key, message in [('review_required', 'update offers require review'),
                         ('updater_unverified', 'packages lack a verified updater')]:
        if counts[key]:
            report['findings'].append(dict(kind=key, summary=f'{counts[key]} {message}'))
    if report['restart'] == 'requested':
        report['findings'].append(dict(kind='restart', summary='System reboot marker is present'))
    compare_offers(store, report, probe)
    finish_report(report)
    store.save(report)
    store.prune()
    return report
