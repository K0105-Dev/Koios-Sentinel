"""Run the real Wazuh 4.14.12 manager and agent without a host installation."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from koios_sentinel.store import Store, redacted
from koios_sentinel.wazuh import Wazuh


# SHA256 from the signed Wazuh stable amd64 Packages index, 2026-12-22.
PACKAGES = {
    'agent': '10400dd31d93939bf2720bf4d93db5818d067b23dc6cbe90d936b414ab020f6b',
    'manager': '119c2fdba1bd4f7618f61cee1e6ee4681c9527a5c52016a03d23b84b8440d3fd',
}


def prepare(root, cache):
    for role, expected in PACKAGES.items():
        filename = f'wazuh-{role}_4.14.12-1_amd64.deb'
        package = root / filename
        if cache:
            shutil.copyfile(cache / filename, package)
        else:
            url = f'https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-{role}/{filename}'
            subprocess.run(['curl', '-q', '-fsS', '--max-time', '600', '-o', package, url], check=True)
        with package.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
                raise ValueError(f'Unexpected package digest for {role}')
        subprocess.run(['dpkg-deb', '-x', package, root / role], check=True)
    (root / '.koios-lab').touch(exist_ok=False)
    subprocess.run(['bash', Path(__file__).resolve().with_name('build.sh')], cwd=root, check=True)


def offline_scan(root, data):
    if data != b'first\nmodified\n':
        raise ValueError('Unexpected lab contents')
    target = root / 'fixture.txt'
    target.write_bytes(data)
    result = subprocess.run([
        'bwrap', '--unshare-net', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
        '--bind', root, root, '--setenv', 'TMPDIR', root, sys.executable, '-m', 'koios_sentinel',
        '--state-dir', root / 'scan-state', 'scan', target
    ], capture_output=True, text=True, timeout=120, check=True)
    report = json.loads(result.stdout)
    assert report['status'] == 'completed' and report['files_scanned'] == 1
    assert not report['findings'] and not report['skipped']
    print('Offline ClamAV scan of the guest file passed.')


def exercise(root):
    store = Store(root / 'state')
    adapter = Wazuh(store)
    feed = root / 'alerts.json'
    command = ['timeout', '75', 'qemu-system-x86_64', '-accel', 'kvm', '-cpu', 'host',
               '-smp', '2', '-m', '3072', '-nic', 'none', '-nodefaults', '-no-reboot',
               '-display', 'none', '-serial', 'stdio', '-kernel', '/boot/vmlinuz-' + os.uname().release,
               '-initrd', 'root.cpio', '-append', 'console=ttyS0 quiet panic=1']
    data = None
    rules = set()
    errors = []
    with subprocess.Popen(command, cwd=root, stdout=subprocess.PIPE, text=True) as vm:
        for line in vm.stdout:
            if ' ERROR:' in line or ' CRITICAL:' in line:
                errors.append(line)
            if line.startswith('LAB_FILE '):
                data = base64.b64decode(line.split()[1], validate=True)
            if not line.startswith('{'):
                continue
            event = json.loads(line)
            assert event['agent']['id'] == '001'
            rule = event['rule']['id']
            rules.add(rule)
            with feed.open('a') as stream:
                stream.write(line)
            report = adapter.ingest(feed, incremental=True)
            assert report['status'] == 'completed'
            summary = json.dumps(redacted(report))
            assert 'lab-agent' not in summary and '/watched' not in summary
            if rule == '510':
                assert '/watched/marker.txt' in event['full_log']
                assert report['rootkit_indicator_count'] == 1 and report['severity'] == 'urgent'
                assert store.held_reports()[0]['report']['id'] == report['id']
                with store.connect() as db:
                    assert db.execute("SELECT kind FROM alerts WHERE report_id=?", (report['id'],)).fetchone() == ('rootcheck',)
            if rule == '550':
                assert report['integrity_alert_count'] == 1
                details = report['findings'][0]['evidence']['syscheck']
                assert details['path'] == '/watched/fixture.txt' and details['mode'] == 'realtime'
                assert details['sha256_before'] == hashlib.sha256(b'first\n').hexdigest()
                assert details['sha256_after'] == hashlib.sha256(b'first\nmodified\n').hexdigest()
            print('Imported rule', rule, flush=True)
        if vm.wait() != 0:
            raise RuntimeError(f'Wazuh guest exited with status {vm.returncode}')
    assert not errors, errors
    offline_scan(root, data)
    assert {'501', '510', '550'} <= rules, rules
    assert Wazuh(store).ingest(feed, incremental=True) is None
    assert adapter.ingest(feed)['duplicate_count'] >= 2
    print('Agent connection, Rootcheck evidence hold, urgent alert, real-time FIM and replay checks passed.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--packages', type=Path, help='local directory with both pinned .deb files')
    args = parser.parse_args()
    if not __debug__ or os.geteuid() == 0:
        parser.error('Run as an ordinary user with Python assertions enabled')
    with tempfile.TemporaryDirectory(prefix='koios-wazuh-') as tmp:
        prepare(Path(tmp), args.packages)
        exercise(Path(tmp))
