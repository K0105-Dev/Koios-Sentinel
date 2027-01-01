"""Read-only ClamAV adapter. Coverage and detections are independent facts."""
from datetime import datetime, timezone
import os
import signal
from pathlib import Path
import stat
import subprocess
import tempfile
import time
import uuid


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def signature_info(output, now=None):
    version = output.strip()
    info = dict(version=version, age_hours=None, stale=None)
    try:
        stamp = version.split('/', 2)[2]
        signature_time = datetime.strptime(stamp, '%a %b %d %H:%M:%S %Y').astimezone()
        age = ((now or datetime.now(timezone.utc)) - signature_time).total_seconds() / 3600
        if age >= 0:
            info.update(age_hours=round(age, 2), stale=age > 48)
    except (IndexError, ValueError, OverflowError, OSError):
        pass
    return info


class ScanDeferred(Exception):
    """A read-only scan stopped at a safe point; no clean result is implied."""


def run_scanner(argv, output, timeout, env, stop_reason, stderr=subprocess.STDOUT):
    with subprocess.Popen(argv, stdout=output, stderr=stderr,
                          env=env, start_new_session=True) as process:
        deadline = time.monotonic() + timeout
        try:
            while True:
                reason = stop_reason() if stop_reason else None
                if reason:
                    raise ScanDeferred(reason)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                try:
                    return process.wait(timeout=min(1, remaining))
                except subprocess.TimeoutExpired:
                    pass
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()


def inventory(scopes, excluded_roots=(), stop_reason=None):
    files, skipped = set(), []

    excluded = frozenset(Path(root) for root in excluded_roots)

    def visit(path):
        reason = stop_reason() if stop_reason else None
        if reason:
            raise ScanDeferred(reason)
        if path in excluded or (excluded and not excluded.isdisjoint(path.parents)):
            skipped.append({'path': str(path), 'reason': 'Excluded mount or runtime scope'})
            return
        try:
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                skipped.append({"path": str(path), "reason": "symlink excluded"})
            elif stat.S_ISDIR(mode):
                with os.scandir(path) as entries:
                    for entry in entries:
                        visit(Path(entry.path))
            elif stat.S_ISREG(mode):
                if '\n' in str(path) or '\r' in str(path):
                    skipped.append({"path": str(path), "reason": "unsupported newline in filename"})
                else:
                    try:
                        str(path).encode('utf-8')
                    except UnicodeError:
                        skipped.append({'path': str(path), 'reason': 'unsupported filename encoding'})
                        return
                    with path.open('rb'):
                        pass
                    files.add(str(path))
            else:
                skipped.append({"path": str(path), "reason": "special file excluded"})
        except (OSError, RecursionError) as exc:
            skipped.append({"path": str(path), "reason": str(exc)})

    for scope in scopes:
        visit(Path(scope))
    return sorted(files), skipped


def scan(scopes, scanner='clamscan', timeout=3600, *, excluded_roots=(), stop_reason=None):
    scopes = list(dict.fromkeys(os.path.abspath(os.path.expanduser(p)) for p in scopes))
    report = {"schema_version": 1, "id": str(uuid.uuid4()), "event_type": "scan",
              "started_at": utcnow(), "scope": scopes, "status": "failed",
              "signature": {"version": None, "age_hours": None, "stale": None},
              "files_discovered": 0, "files_scanned": 0, "skipped": [],
              "findings": [], "errors": [], "exit_code": None}
    start = time.monotonic()
    files = []
    env = dict(os.environ, LC_ALL='C')
    try:
        files, report['skipped'] = inventory(scopes, excluded_roots, stop_reason)
        report['files_discovered'] = len(files)
        with tempfile.TemporaryFile() as version, tempfile.TemporaryFile() as errors:
            code = run_scanner([scanner, '--version'], version, min(timeout, 30), env, stop_reason, errors)
            if code != 0:
                errors.seek(0)
                raise RuntimeError('Scanner version check failed: ' + errors.read(4096).decode(errors='replace').strip())
            version.seek(0)
            report['signature'] = signature_info(version.read(4096).decode(errors='replace'))
        reason = stop_reason() if stop_reason else None
        if reason:
            raise ScanDeferred(reason)
        if files:
            with tempfile.TemporaryDirectory(prefix='koios-scan-') as temp:
                listing = Path(temp) / 'files'
                # Broad scans can contain millions of paths. Keep the manifest
                # on disk and keep checking power and owner controls as it grows.
                with listing.open('w', encoding='utf-8') as paths:
                    for index, path in enumerate(files):
                        if stop_reason and index % 1024 == 0:
                            reason = stop_reason()
                            if reason:
                                raise ScanDeferred(reason)
                        paths.write(path + '\n')
                with (Path(temp) / 'output').open('w+', encoding='utf-8', errors='replace') as output:
                    try:
                        report['exit_code'] = run_scanner(
                            [scanner, '--stdout', '--no-summary', '--verbose',
                             '--follow-dir-symlinks=0', '--follow-file-symlinks=0',
                             '--alert-exceeds-max=yes', '--alert-encrypted=yes',
                             '--file-list=' + str(listing)],
                            output, timeout, env, stop_reason)
                    except ScanDeferred as exc:
                        report['deferred_reason'] = str(exc)
                        report['errors'].append('Scan deferred: ' + str(exc))
                    except subprocess.TimeoutExpired:
                        report['errors'].append(f'Scanner timed out after {timeout} seconds')
                    finally:
                        output.seek(0)
                        parse_output(output, files, report)
            if report['exit_code'] not in (0, 1, None):
                report['errors'].append(f"Scanner exited with code {report['exit_code']}")
        else:
            report['exit_code'] = 0
        if report['errors'] and not report['files_scanned']:
            report['status'] = 'failed'
        elif report['skipped'] or report['errors']:
            report['status'] = 'incomplete'
        else:
            report['status'] = 'completed'
    except ScanDeferred as exc:
        report['deferred_reason'] = str(exc)
        report['errors'].append('Scan deferred before scanning: ' + str(exc))
        # Summarize untouched scopes without allocating a second record per file.
        reason = 'scanner did not start' if files else 'enumeration stopped; coverage unknown'
        report['skipped'].extend({'path': p, 'reason': reason} for p in scopes)
    except (OSError, subprocess.TimeoutExpired, RuntimeError) as exc:
        report['errors'].append(str(exc))
        skipped_paths = {item['path'] for item in report['skipped']}
        report['skipped'].extend({'path': p, 'reason': 'scanner did not complete'} for p in files if p not in skipped_paths)
    report['finished_at'] = utcnow()
    report['duration_seconds'] = round(time.monotonic() - start, 3)
    report['severity'] = ('urgent' if report['findings'] else
                          'warning' if report['status'] != 'completed' or
                          report['signature']['stale'] is not False else 'info')
    return report


def parse_output(lines, files, report):
    pending = set(files)
    for line in lines:
        line = line.rstrip('\r\n')
        path, sep, result = line.rpartition(': ')
        if sep and path in pending:
            pending.remove(path)
            if result == 'OK' or result == 'Empty file':
                report['files_scanned'] += 1
            elif result.endswith(' FOUND'):
                name = result.removesuffix(' FOUND')
                if name.startswith(('Heuristics.Limits.', 'Heuristics.Encrypted.')):
                    report['skipped'].append({'path': path, 'reason': name})
                else:
                    report['files_scanned'] += 1
                    report['findings'].append({'path': path, 'signature': name})
            else:
                report['skipped'].append({'path': path, 'reason': result})
        elif 'ERROR' in line or 'WARNING' in line:
            report['errors'].append(line)
    report['skipped'].extend({'path': p, 'reason': 'no scan result returned'} for p in sorted(pending))
