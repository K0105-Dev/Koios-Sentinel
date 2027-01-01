"""Check quarantine refusal across real same-device Linux bind mounts."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

from koios_sentinel import vault
from koios_sentinel.events import finish_report, new_report
from koios_sentinel.policy import Action, Policy
from koios_sentinel.store import Store


def check(root):
    action = Action(**json.loads((root / 'plan.json').read_text()))
    source = Path(action.target)
    assert source == root / 'Downloads/sample' and source.read_bytes() == b'fixture'
    assert Path(action.parameters['destination']).parent == root / 'state/quarantine'
    store = Store(root / 'state')
    assert source.stat().st_dev == store.directory.stat().st_dev
    with patch.object(Path, 'home', return_value=root), patch('koios_sentinel.quarantine.verify_detection'):
        for operation in (lambda: vault.revalidate(store, action), lambda: vault.move(action)):
            try:
                operation()
            except ValueError as exc:
                assert 'same mount' in str(exc), exc
            else:
                raise AssertionError('Unexpected cross-mount move eligibility')
            assert source.read_bytes() == b'fixture'
            assert source.stat().st_mode & 0o777 == 0o700
            assert not Path(action.parameters['destination']).exists()


def run(root):
    store = Store(root / 'state')
    Policy(store)
    source = root / 'Downloads' / 'sample'
    source.parent.mkdir()
    source.write_bytes(b'fixture')
    source.chmod(0o700)
    report = new_report('scan', [str(source)], 'files')
    report['findings'] = [dict(path=str(source), signature='Synthetic')]
    store.save(finish_report(report))
    with patch.object(Path, 'home', return_value=root), patch('koios_sentinel.quarantine.verify_detection'), \
         patch.object(vault, 'pilot', return_value={'observed_days': 7}):
        vault.enable(store, True)
        action = vault.plan(store, report['id'], 1)
    (root / 'plan.json').write_text(action.canonical())
    for alias in (source.parent, source, store.directory):
        subprocess.run(['bwrap', '--unshare-all', '--die-with-parent', '--ro-bind', '/', '/',
                        '--proc', '/proc', '--dev', '/dev', '--bind', root, root, '--bind', alias, alias,
                        sys.executable, Path(__file__).resolve(), '--guest'], check=True,
                       env=dict(os.environ, KOIOS_MOUNT_FIXTURE=str(root)), timeout=20)
    print('Directory, file and state bind mounts rejected before changing source permissions.')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Run with assertions enabled')
    if sys.argv[1:] == ['--guest']:
        check(Path(os.environ['KOIOS_MOUNT_FIXTURE']))
    else:
        with tempfile.TemporaryDirectory() as tmp:
            run(Path(tmp).resolve())
