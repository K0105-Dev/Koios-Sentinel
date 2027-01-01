"""Run the real Wazuh 4.14.12 manager and agent without a host installation."""
import argparse
import base64
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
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


def prepare(root, cache, pair):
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
    subprocess.run(['bash', Path(__file__).resolve().with_name('build.sh'), 'pair' if pair else 'single'], cwd=root, check=True)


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


def launch(stack, root, image, link=None, output=subprocess.PIPE):
    command = ['timeout', '75', 'qemu-system-x86_64', '-accel', 'kvm', '-cpu', 'host',
               '-smp', '2', '-m', '3072', '-nodefaults', '-no-reboot',
               '-display', 'none', '-serial', 'stdio', '-kernel', '/boot/vmlinuz-' + os.uname().release,
               '-initrd', image, '-append', 'console=ttyS0 quiet panic=1']
    descriptors = ()
    if link is None:
        command.extend(['-nic', 'none'])
    else:
        descriptors = (link.fileno(),)
        suffix = '01' if image == 'root.cpio' else '02'
        command.extend(['-netdev', f'socket,id=wire,fd={link.fileno()}',
                        '-device', 'e1000,netdev=wire,mac=52:54:00:00:00:' + suffix])
    return stack.enter_context(subprocess.Popen(command, cwd=root, pass_fds=descriptors,
                                                stdout=output, text=True))


def exercise(root, pair):
    store = Store(root / 'state')
    adapter = Wazuh(store)
    feed = root / 'alerts.json'
    data = None
    rules = set()
    batches = []
    seen = set()
    errors = []
    with ExitStack() as stack:
        if pair:
            # A Unix socket pair connects only these two NICs, without a bridge or NAT.
            manager, agent = socket.socketpair()
            log = stack.enter_context(tempfile.TemporaryFile(mode='w+t'))
            with manager, agent:
                vm = launch(stack, root, 'root.cpio', manager)
                endpoint = launch(stack, root, 'endpoint.cpio', agent, log)
        else:
            vm = launch(stack, root, 'root.cpio')
        for line in vm.stdout:
            if ' ERROR:' in line or ' CRITICAL:' in line:
                errors.append(line)
            if line.startswith('LAB_FILE '):
                data = base64.b64decode(line.split()[1], validate=True)
            if pair and line.startswith('LAB_SENT '):
                assert int(line.split()[1]) == len(seen)
                batches.append(rules.copy())
            if not line.startswith('{'):
                continue
            event = json.loads(line)
            assert event['id'] not in seen
            seen.add(event['id'])
            assert event['agent']['id'] == '001' and event['agent']['name'] == 'lab-agent'
            if pair:
                assert event['agent']['ip'] == '192.0.2.2'
            rule = event['rule']['id']
            rules.add(rule)
            with feed.open('a') as stream:
                stream.write(line)
            report = adapter.ingest(feed, incremental=True)
            assert report['status'] == 'completed'
            assert report['coverage']['checked'] == 1
            assert report['end_offset'] == feed.stat().st_size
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
        if pair:
            if endpoint.wait() != 0:
                raise RuntimeError(f'Agent guest exited with status {endpoint.returncode}')
            log.seek(0)
            for line in log:
                if line.startswith('LAB_FILE '):
                    data = base64.b64decode(line.split()[1], validate=True)
                if ' ERROR:' in line or ' CRITICAL:' in line:
                    errors.append(line)
    assert not errors, errors
    if pair:
        assert any('510' in batch and '550' not in batch for batch in batches), batches
        assert batches[-1] == rules, batches
    offline_scan(root, data)
    assert {'501', '510', '550'} <= rules, rules
    assert Wazuh(store).ingest(feed, incremental=True) is None
    assert adapter.ingest(feed)['duplicate_count'] >= 2
    print('Agent connection, Rootcheck evidence hold, urgent alert, real-time FIM and replay checks passed.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--packages', type=Path, help='local directory with both pinned .deb files')
    parser.add_argument('--pair', action='store_true', help='run agent and manager in separate guests')
    args = parser.parse_args()
    if not __debug__ or os.geteuid() == 0:
        parser.error('Run as an ordinary user with Python assertions enabled')
    with tempfile.TemporaryDirectory(prefix='koios-wazuh-') as tmp:
        prepare(Path(tmp), args.packages, args.pair)
        exercise(Path(tmp), args.pair)
