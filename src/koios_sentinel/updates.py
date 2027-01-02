"""Observation-only update planning and exact preview revalidation."""
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess

from .inventory import definitions, dpkg_issues
from .policy import Action
from .system_snapshot import command

PACKAGE = r'[a-z0-9][a-z0-9+.-]+(?::[a-z0-9-]+)?'
VERSION = r'[0-9][a-zA-Z0-9.+:~_-]*'


def cached_archives(changes, runner, directory=Path('/var/cache/apt/archives')):
    """Identify prior-version archives without extracting or installing them."""
    previous = [row for row in changes if row['installed'] is not None]
    for row in previous:
        row['archive'] = {'state': 'unverified'}
    if not previous or len(previous) > 64:
        return
    query = runner(['/usr/bin/dpkg-query', '-W', '-f=${Package}\\t${Version}\\t${Architecture}\\n',
                    *[row['package'] for row in previous]])
    if not query['ok']:
        return
    installed = [line.split('\t') for line in query['text'].splitlines()]
    budget = 256 * 1024 * 1024
    for row in previous:
        name, _, qualifier = row['package'].partition(':')
        version = row['installed']
        matches = [item[2] for item in installed if len(item) == 3 and item[:2] == [name, version]
                   and re.fullmatch('[a-z0-9-]+', item[2]) and (not qualifier or qualifier == item[2])]
        if len(matches) != 1:
            continue
        arch = matches[0]
        path = directory / f"{name}_{version.replace(':', '%3a')}_{arch}.deb"
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            row['archive'] = {'state': 'missing'}
            continue
        except OSError:
            continue
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_size > budget:
                continue
            budget -= before.st_size
            result = subprocess.run(['/usr/bin/dpkg-deb', '-f', f'/proc/self/fd/{fd}',
                                     'Package', 'Version', 'Architecture'], pass_fds=(fd,),
                                    env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'}, capture_output=True, timeout=3)
            expected = f'Package: {name}\nVersion: {version}\nArchitecture: {arch}\n'.encode()
            if result.returncode or result.stdout != expected:
                continue
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            after = os.fstat(fd)
            if (before.st_ctime_ns == after.st_ctime_ns and
                    os.path.samestat(after, path.lstat())):
                row['archive'] = dict(state='matched', architecture=arch, sha256=digest)
        except (OSError, subprocess.TimeoutExpired):
            continue
        finally:
            os.close(fd)


class NoUpgrade(ValueError):
    """The installed and cached candidate versions are identical."""


def apt_preview(package, runner=command):
    if not isinstance(package, str) or not re.fullmatch(PACKAGE, package):
        raise ValueError('Expected one installed Debian package name')
    if dpkg_issues(runner):
        raise ValueError('Debian package configuration is incomplete. Review the inventory before simulating updates.')
    policy = runner(['/usr/bin/apt-cache', 'policy', package])
    if not policy['ok']:
        raise ValueError('APT candidate metadata unavailable')
    installed = re.findall(r'^  Installed: (' + VERSION + r')$', policy['text'], re.M)
    candidate = re.findall(r'^  Candidate: (' + VERSION + r')$', policy['text'], re.M)
    if len(installed) == len(candidate) == 1 and installed == candidate:
        raise NoUpgrade('No distinct installed and candidate versions available')
    if len(installed) != 1 or len(candidate) != 1:
        raise ValueError('No distinct installed and candidate versions available')
    if not runner(['/usr/bin/dpkg', '--compare-versions', installed[0], 'lt', candidate[0]])['ok']:
        raise ValueError('Candidate is not a verified upgrade')
    result = runner(['/usr/bin/apt-get', '--simulate', '--no-remove', '--only-upgrade',
                     'install', package + '=' + candidate[0]])
    if not result['ok']:
        raise ValueError('APT could not simulate this upgrade without removals')
    changes, configured = {}, {}
    summary = None
    for line in result['text'].splitlines():
        counts = re.fullmatch(r'(\d+) upgraded, (\d+) newly installed, (\d+) to remove and \d+ not upgraded\.', line)
        if counts:
            if summary is not None:
                raise ValueError('Ambiguous APT summary')
            summary = tuple(map(int, counts.groups()))
        if not line.startswith(('Inst ', 'Conf ', 'Remv ', 'Purg ')):
            continue
        if line.startswith('Inst '):
            line = line.removesuffix(' []')
        match = re.fullmatch(r'(Inst|Conf) (' + PACKAGE + r')(?: \[(' + VERSION +
                             r')\])? \((' + VERSION + r') ([^()]+)\)', line)
        if not match:
            raise ValueError('Unsupported package change in APT simulation')
        operation, name, previous, version, origin = match.groups()
        if operation == 'Inst':
            if name in changes:
                raise ValueError('Duplicate package change')
            changes[name] = dict(package=name, installed=previous, candidate=version, source=origin,
                                 classification='unclassified')
        else:
            if name in configured or previous is not None:
                raise ValueError('Unexpected configuration step')
            configured[name] = version
    new = sum(row['installed'] is None for row in changes.values())
    if summary != (len(changes) - new, new, 0) or configured != {k: v['candidate'] for k,v in changes.items()}:
        raise ValueError('APT transaction coverage is incomplete')
    target = changes.get(package)
    if not target or target['installed'] != installed[0] or target['candidate'] != candidate[0]:
        raise ValueError('Target version differs from cached candidate or installed version')
    cached_archives(list(changes.values()), runner)
    return Action('install_update', package, {
        'adapter': 'apt_simulation', 'changes': list(changes.values()),
        'restart': 'unknown', 'urgency': 'unknown',
        'recovery': 'Matched archives have the installed package name, version and architecture. Authenticity and restoration remain unverified.',
        'simulation_only': True,
    }, 'Review cached APT upgrade and dependency changes', requires_elevation=True,
        update_class='unclassified', disruptive=True, reversible=False)


def inventory_preview(policy, report_id, package):
    """Only simulate the exact cached offer selected in a local inventory."""
    store = policy.store
    if store.setting('emergency_stop', False):
        raise ValueError('Emergency stop is active.')
    report = store.get(report_id)
    if not report or report['event_type'] != 'inventory':
        raise ValueError('Inventory report unavailable')
    matches = [row for row in report['packages'].get('apt', []) if row['name'] == package]
    if len(matches) != 1 or matches[0]['state'] != 'review_required':
        raise ValueError('Select a unique APT offer requiring review')
    offer = matches[0]
    action = apt_preview(package)
    target = next(row for row in action.parameters['changes'] if row['package'] == package)
    if (target['installed'], target['candidate']) != (offer['version'], offer['candidate']):
        raise ValueError('Package versions changed. Collect a new inventory before reviewing.')
    result = dict(policy.preview(action), report_id=report_id)
    with store.connect() as db:
        policy._audit(db, 'update_simulated', details={'report_id': report_id, **result})
    return result


def flatpak_preview(store, report_id, installation, ref, runner=command):
    """Re-read one previously inventoried offer. Never authorize a transaction."""
    from .inventory import flatpak_details
    if (not isinstance(report_id, str) or not isinstance(ref, str) or not ref
            or installation not in ('user', 'system') or store.setting('flatpak_checks', False) is not True):
        raise ValueError('Select a Flatpak inventory offer with remote checks enabled.')
    report = store.get(report_id)
    if not report or report['event_type'] != 'inventory':
        raise ValueError('Inventory report unavailable')
    rows = [r for r in report['packages'].get('flatpak', []) if r.get('flatpak_ref') == ref
            and r['installation'] == installation and r['state'] == 'review_required']
    if len(rows) != 1:
        raise ValueError('Select one Flatpak offer with full commit IDs.')
    row, = rows
    probe = flatpak_details(store, runner)
    local = probe(row)
    if (local != (ref, row['active_commit']) or row['active_commit'] == row['candidate_commit']
            or probe(row, remote=True) != (ref, row['candidate_commit'])):
        raise ValueError('Flatpak offer changed or unavailable. Collect a new inventory.')
    return Action('install_update', ref, dict(
        adapter='flatpak_review', simulation_only=True, report_id=report_id,
        installation=installation, origin=row['origin'], urgency='unknown', restart='unknown',
        changes=[dict(package=row['name'], architecture=row['arch'], branch=row['branch'],
                      installed=row['active_commit'], candidate=row['candidate_commit'])],
        recovery='Rollback availability unverified. Dependencies and permission changes have not been reviewed.'),
        'Review one unclassified Flatpak offer. This decision cannot install software.',
        requires_elevation=installation == 'system')


def flatpak_version(action, runner):
    params = action.parameters
    change, = params['changes']
    installation = params['installation']
    if installation not in ('user', 'system'):
        raise ValueError('Invalid Flatpak installation')
    result = runner(['/usr/bin/flatpak', 'info', '--' + installation, '--show-ref', '--show-commit',
                     '--show-origin', '--', action.target], merge_errors=True)
    fields = result['text'].split() if result['ok'] else []
    observed = (fields[2] if len(fields) == 3 and fields[:2] == [action.target, params['origin']]
                and re.fullmatch('[0-9a-f]{64}', fields[2]) else None)
    state = ('unverified' if not observed else 'matched' if observed == change['candidate']
             else 'unchanged' if observed == change['installed'] else 'different')
    return dict(package=change['package'], architecture=change['architecture'],
                expected=change['candidate'], observed=observed, state=state)


def definition_preview(runner=command):
    info = definitions(runner)
    if info['stale'] is None:
        raise ValueError('Verify the ClamAV definition timestamp before review')
    return Action('refresh_definitions', 'ClamAV system definitions', {
        'adapter': 'clamav_definition_review', 'installed': info['version'],
        'urgency': 'older than 48 hours' if info['stale'] else 'within 48 hours',
        'candidate': 'unknown until repository contact',
        'risk': 'A refresh downloads new detection data and may change scan results.',
        'restart': 'Running antivirus services may need to reload definitions.',
        'recovery': 'Previous database backup and restoration are unverified.',
        'simulation_only': True,
    }, 'Review a system-wide ClamAV definition refresh', requires_elevation=True, reversible=False)


def inventory_definition_preview(policy, report_id, runner=command):
    """Review the recorded version against current local evidence, without downloads."""
    if policy.store.setting('emergency_stop', False):
        raise ValueError('Emergency stop is active.')
    report = policy.store.get(report_id)
    if not report or report['event_type'] != 'inventory' or not report.get('definitions'):
        raise ValueError('Select an inventory with a recorded ClamAV version.')
    action = definition_preview(runner)
    if action.parameters['installed'] != report['definitions']['version']:
        raise ValueError('Definitions changed. Collect a new inventory before reviewing.')
    daemon = updater_unit('clamav-freshclam.service', runner)
    timer = updater_unit('clamav-freshclam-once.timer', runner)
    job = updater_unit('clamav-freshclam-once.service', runner)
    result = dict(policy.preview(action), report_id=report_id, freshclam={**daemon, 'timer': timer, 'job': job})
    with policy.store.connect() as db:
        policy._audit(db, 'definitions_reviewed', details={'report_id': report_id, **result})
    return result


def updater_unit(unit, runner=command):
    """Separate continuous updates, scheduled activation and the last completed job."""
    result = runner(['/usr/bin/systemctl', 'show', unit,
                     '--property=LoadState,ActiveState,UnitFileState,Result,ExecMainExitTimestamp'])
    fields = dict(line.split('=', 1) for line in result['text'].splitlines() if '=' in line)
    info = {'state': None, 'startup': None}
    if not result['ok'] or fields.get('LoadState') != 'loaded':
        return info
    if fields.get('ActiveState') in ('active', 'inactive', 'failed', 'activating', 'deactivating'):
        info['state'] = fields['ActiveState']
    if fields.get('UnitFileState') in ('enabled', 'disabled', 'masked', 'static'):
        info['startup'] = fields['UnitFileState']
    exited = fields.get('ExecMainExitTimestamp', '')
    if (unit == 'clamav-freshclam-once.service' and info['state'] in ('inactive', 'failed')
            and re.fullmatch(r'[A-Za-z]{3} \d{4}-\d\d-\d\d \d\d:\d\d:\d\d [A-Za-z0-9+:-]+', exited)
            and fields.get('Result') in ('success', 'exit-code', 'signal', 'timeout', 'core-dump', 'oom-kill')):
        info.update(exited=exited, result=fields['Result'])
    return info


def installed_versions(changes, runner=command):
    """Compare a single dpkg snapshot with the reviewed transaction."""
    query = runner(['/usr/bin/dpkg-query', '-W',
                    '-f=${Package}\\t${Architecture}\\t${Version}\\t${Status}\\n'])
    if not query['ok'] or not query['text'].strip():
        raise ValueError('Package database unavailable')
    packages = {}
    for line in query['text'].splitlines():
        fields = line.split('\t')
        if len(fields) != 4:
            raise ValueError('Unrecognized installed package record')
        name, arch, version, status = fields
        if (name, arch) in packages:
            raise ValueError('Ambiguous package database')
        packages[name, arch] = (version, status)
    checks = []
    for change in changes:
        name, _, qualifier = change['package'].partition(':')
        match = re.search(r'\[([a-z0-9-]+)\]$', change['source'])
        arch = match[1] if match else None
        version, status = packages.get((name, arch), (None, None))
        if not arch or (qualifier and qualifier != arch):
            state = 'unknown_architecture'
        elif status is None or status.endswith((' config-files', ' not-installed')):
            state = 'absent'
            version = None
        elif status not in ('install ok installed', 'hold ok installed'):
            state = 'needs_attention'
        elif version == change['candidate']:
            state = 'matched'
        elif version == change['installed']:
            state = 'prior_version'
        else:
            state = 'different_version'
        checks.append(dict(package=change['package'], architecture=arch, expected=change['candidate'],
                           observed=version, state=state))
    return checks


def verify_update(policy, request_id, runner=command, marker=Path('/run/reboot-required')):
    """Record a read-only observation. A review decision confers no install authority."""
    stopped = policy.scan_controls()
    if stopped():
        raise ValueError('Verification paused by owner controls')
    request = policy.get(request_id)
    action = Action(**request['action'])
    if request['state'] != 'approved' or action.fingerprint() != request['fingerprint']:
        raise ValueError('Choose an approved update review')
    adapter = action.parameters.get('adapter')
    changes = action.parameters.get('changes')
    if action.operation == 'refresh_definitions' and adapter == 'clamav_definition_review':
        before = action.parameters['installed']
        info = definitions(runner)
        previous = int(before.split('/')[1])
        current = int(info['version'].split('/')[1])
        state = 'advanced' if current > previous else 'unchanged' if current == previous else 'regressed'
        result = dict(request_id=request_id, fingerprint=request['fingerprint'], kind='definitions',
                      reviewed=before, observed=info['version'], state=state, stale=info['stale'],
                      age_hours=info['age_hours'], verified=state == 'advanced' and info['stale'] is False,
                      limitation='Local database only. This cannot confirm the latest available version, '
                                 'who refreshed it or whether running services reloaded it.')
    elif action.operation == 'install_update' and adapter in ('apt_simulation', 'flatpak_review') and changes:
        checks = ([flatpak_version(action, runner)] if adapter == 'flatpak_review'
                  else installed_versions(changes, runner))
        matched = sum(row['state'] == 'matched' for row in checks)
        result = dict(request_id=request_id, fingerprint=request['fingerprint'], checks=checks,
                      matched=matched, total=len(checks), verified=matched == len(checks),
                      restart='requested' if marker.is_file() else 'unknown',
                      limitation='Version check only. This does not verify application health or who installed the packages.')
    else:
        raise ValueError('Choose an approved APT, Flatpak or ClamAV review')
    with policy.store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        current = db.execute('SELECT state, action FROM action_requests WHERE id=?', (request_id,)).fetchone()
        if stopped() or current != ('approved', action.canonical()):
            raise ValueError('Verification interrupted or review changed')
        policy._audit(db, 'update_versions_checked', request_id, result)
    return result


def reviewed_updates(store, page):
    """List retained update decisions independently of the rolling activity feed."""
    if page < 1:
        raise ValueError('Invalid review page')
    where = """state='approved' AND (json_extract(action,'$.operation'),
        json_extract(action,'$.parameters.adapter')) IN (
        ('install_update','apt_simulation'), ('install_update','flatpak_review'), ('refresh_definitions','clamav_definition_review'))"""
    with store.connect() as db:
        db.execute('BEGIN')
        total = db.execute(f'SELECT count(*) FROM action_requests WHERE {where}').fetchone()[0]
        pages = max(1, (total + 9) // 10)
        page = min(page, pages)
        rows = db.execute(f"""SELECT id, decided_at, json_extract(action,'$.target'),
            json_array_length(action,'$.parameters.changes'), fingerprint, json_extract(action,'$.operation'),
            (SELECT time FROM audit WHERE request_id=action_requests.id AND event='update_versions_checked'
             ORDER BY sequence DESC LIMIT 1)
            FROM action_requests WHERE {where} ORDER BY decided_at DESC, id LIMIT 10 OFFSET ?""",
            ((page - 1) * 10,)).fetchall()
    return dict(page=page, pages=pages, total=total, items=[
        dict(id=identifier, reviewed=reviewed, target=target, count=count,
             fingerprint=fingerprint, last_check=checked, operation=operation)
        for identifier, reviewed, target, count, fingerprint, operation, checked in rows])


def queue_review(policy, report_id, fingerprint, package=None):
    guard = policy.scan_controls()
    if guard():
        raise ValueError('Owner controls have paused review requests.')
    current = (inventory_definition_preview(policy, report_id) if package is None
               else inventory_preview(policy, report_id, package))
    action = Action(**current['action'])
    if action.fingerprint() != fingerprint:
        raise ValueError('The plan changed. Preview it again before queueing.')
    return policy.request(action, review_guard=guard)
