"""Check real Flatpak inventory against a disposable file-only runtime repository."""
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import time

from unittest.mock import patch

from koios_sentinel.inventory import collect
from koios_sentinel.jobs import Jobs
from koios_sentinel.maintenance import configure, plan, latest_plan, queue_plan
from koios_sentinel.policy import Policy
from koios_sentinel.updates import flatpak_preview, verify_update, reviewed_updates
from koios_sentinel.store import Store, redacted


def main():
    binary = shutil.which('flatpak')
    if not binary:
        raise SystemExit('Flatpak required')
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = dict(PATH=os.environ['PATH'], LC_ALL='C', HOME=tmp,
                   XDG_RUNTIME_DIR=tmp, FLATPAK_USER_DIR=str(root / 'user'),
                   FLATPAK_SYSTEM_DIR=str(root / 'system'))
        if 'LD_LIBRARY_PATH' in os.environ:
            env['LD_LIBRARY_PATH'] = os.environ['LD_LIBRARY_PATH']

        def flatpak(*args):
            return subprocess.run([binary, *args], env=env, cwd=root, text=True, timeout=30,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True).stdout

        store = Store(root / 'state')
        target = 'org.koios.Fixture'
        runtime = target + '/' + flatpak('--default-arch').strip() + '/stable'
        (root / 'build/files').mkdir(parents=True)
        (root / 'build/usr/share').mkdir(parents=True)
        (root / 'build/metadata').write_text(
            f'[Runtime]\nname={target}\nruntime={runtime}\nsdk={runtime}\n')

        def publish(version):
            (root / 'build/usr/share/version').write_text(version)
            flatpak('build-export', '--runtime', 'repo', 'build', 'stable')

        def runner(argv, **kwargs):
            if Path(argv[0]).name != 'flatpak':
                return dict(ok=False, text='')
            if argv[1] in ('remote-ls', 'remote-info'):
                assert store.setting('flatpak_checks', False)
            return dict(ok=True, text=flatpak(*argv[1:]))

        def inventory():
            return collect(store, runner, root / 'restart')

        publish('1')
        flatpak('remote-add', '--user', '--no-gpg-verify', 'fixture', (root / 'repo').as_uri())
        flatpak('install', '--user', '--noninteractive', 'fixture', target)
        store.set_setting('flatpak_checks', True)
        assert inventory()['packages']['flatpak'][0]['state'] == 'flatpak_no_offer'
        time.sleep(1)
        publish('2')
        report = inventory()
        row, = report['packages']['flatpak']
        assert row['state'] == 'review_required' and row['active_commit'] != row['candidate_commit']
        assert len(row['candidate_commit']) == len(row['active_commit']) == 64
        assert row['flatpak_ref'] == 'runtime/' + runtime
        assert target not in str(redacted(report))
        store.set_setting('flatpak_checks', False)

        def outcome():
            return inventory()['offer_outcomes']['flatpak_user']['rows'][0]['state']

        assert outcome() == 'unchanged'
        policy = Policy(store)
        store.set_setting('flatpak_checks', True)

        def request_review(inventory_report):
            action = flatpak_preview(store, inventory_report['id'], 'user', row['flatpak_ref'], runner)
            request = policy.request(action)
            assert request['level'] == 'restricted'
            return request['id'], request['fingerprint']

        def decide(request):
            with patch('koios_sentinel.updates.flatpak_preview',
                       side_effect=lambda *args: flatpak_preview(*args, runner=runner)):
                return policy.decide(*request, True)['state']

        stale = request_review(report)
        time.sleep(1)
        publish('3')
        assert decide(stale) == 'invalidated'
        inventory()
        jobs = Jobs(store, resources=lambda: None)
        name = 'flatpak:user:' + row['flatpak_ref']
        job, = configure(jobs, [name])['jobs']
        with patch('koios_sentinel.maintenance.flatpak_preview',
                   side_effect=lambda *args: flatpak_preview(*args, runner=runner)):
            assert plan(jobs, job, idle=lambda: None)['state'] == 'completed'
            weekly = latest_plan(store)
            item, = weekly['results']
            assert item['state'] == 'review_required' and policy.open_requests()['total'] == 0
            queued = queue_plan(policy, weekly['sequence'], name, item['preview']['fingerprint'])
            current = queued['id'], queued['fingerprint']
        assert decide(current) == 'approved'
        store.set_setting('flatpak_checks', False)
        assert reviewed_updates(store, 1)['total'] == 1
        assert not verify_update(policy, current[0], runner)['verified']
        flatpak('update', '--user', '--noninteractive', target)
        assert verify_update(policy, current[0], runner)['verified']
        assert outcome() == 'matched'
        print('Flatpak fixture passed: no offer, review, changed offer invalidated, weekly review, offline full commit match')


if __name__ == '__main__':
    main()
