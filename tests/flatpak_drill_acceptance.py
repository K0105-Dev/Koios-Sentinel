"""Real Flatpak and OSTree are required. Everything lives in temporary installations."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from koios_sentinel.flatpak_drill import Fixture, action, worker
from koios_sentinel.recovery import Journal
from koios_sentinel.store import Store


def main():
    result = subprocess.run([sys.executable, '-m', 'koios_sentinel', 'flatpak-drill'],
                            capture_output=True, check=True, timeout=90)
    report = json.loads(result.stdout)
    assert report['restored'] and report['offline_restore']
    assert report['previous'] != report['replacement']
    events = report['audit']
    claims = [item['request_id'] for item in events if item['event'] == 'drill_claimed']
    assert len(set(claims)) == len(claims) == 2
    assert [item['event'] for item in events if item['event'].startswith('drill_')] == [
        'drill_claimed', 'drill_applying', 'drill_review_required', 'drill_restoring',
        'drill_claimed', 'drill_verified', 'drill_restored']

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        fixture = Fixture(root)
        old, new = fixture.prepare()
        journal = Journal(Store(root / 'state'))
        request = journal.policy.request(action(fixture.ref, old, new, None))
        identifier = request['id']
        journal.policy.decide(identifier, request['fingerprint'], True)
        fixture.flatpak('update', '--user', '--noninteractive', fixture.ref)
        try:
            worker(root, identifier, old, new, None)
        except ValueError as exc:
            assert 'starting deployment' in str(exc)
        else:
            raise AssertionError('Changed deployment accepted')
        assert journal.policy.get(identifier)['state'] == 'approved'
        assert fixture.deployed() == (new, '2')
        fixture.snapshot(new)
        fixture.verify_backup(new, '2')
        commit = fixture.backup / 'objects' / new[:2] / (new[2:] + '.commit')
        commit.write_bytes(b'damaged')
        try:
            fixture.verify_backup(new, '2')
        except ValueError as exc:
            assert 'fsck' in str(exc)
        else:
            raise AssertionError('Corrupt snapshot accepted')
        assert fixture.deployed() == (new, '2')
    print('Offline rollback, interrupted workers, deployment drift and damaged snapshot checks passed')


if __name__ == '__main__':
    main()
