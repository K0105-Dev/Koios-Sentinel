"""Read package metadata without launching an updater or installing software."""
from pathlib import Path
import re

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


def flatpak_rows(text):
    for line in text.splitlines():
        name, version, branch, installation = line.split('\t')
        if not name or not installation:
            raise ValueError
        yield dict(name=name, version=version or None, branch=branch,
                   installation=installation, state='update_unknown')


BACKENDS = {
    'apt': (['apt', 'list', '--installed'], apt_rows),
    'snap': (['snap', 'list'], snap_rows),
    'flatpak': (['flatpak', 'list', '--columns=application,version,branch,installation'], flatpak_rows),
}


def collect(store, runner=command, marker=Path('/run/reboot-required')):
    report = new_report('inventory', [*BACKENDS, 'dpkg', 'clamav'], 'checks')
    report['coverage']['discovered'] = len(report['scope'])
    report['packages'] = {}
    counts = dict(installed=0, review_required=0, updater_unverified=0,
                  update_unknown=0, no_cached_offer=0)
    report['package_counts'] = counts
    report['limitations'] = ['APT uses cached metadata. Repository freshness is unknown.',
                             'A missing reboot marker cannot rule out pending restarts.']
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
        if backend != 'apt' and rows:
            report['skipped'].append(dict(path=backend, reason='Installed versions only. Update availability unknown.'))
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
    for key, message in [('review_required', 'cached update offers require review'),
                         ('updater_unverified', 'packages lack a verified updater')]:
        if counts[key]:
            report['findings'].append(dict(kind=key, summary=f'{counts[key]} {message}'))
    if report['restart'] == 'requested':
        report['findings'].append(dict(kind='restart', summary='System reboot marker is present'))
    finish_report(report)
    store.save(report)
    store.prune()
    return report
