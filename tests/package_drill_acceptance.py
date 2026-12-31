"""Run on Debian hosts with Bubblewrap and user namespaces."""
import json
import subprocess
import sys

result = subprocess.run([sys.executable, '-m', 'koios_sentinel', 'package-drill'],
                        check=True, capture_output=True, timeout=120)
report = json.loads(result.stdout)
for case, expected in [
    (report, ['2', '1']),
    (report['before_configuration']['upgrade'], ['unpacked-2', '1']),
    (report['before_configuration']['rollback'], ['2', 'unpacked-1', '1']),
]:
    assert case['restored']
    steps = case['transactions']
    assert [s['package_state'] for s in steps] == expected
    assert all(s['phase'] == 'review_required' for s in steps[:-1])
    assert steps[-1]['phase'] == 'restored'
    assert all(s['installed'] is None for s in steps if s['package_state'].startswith('unpacked-'))
    claims = [a['request_id'] for a in case['audit'] if a['event'] == 'drill_claimed']
    assert len(claims) == len(set(claims)) == len(expected)
print('All three isolated dpkg scenarios passed with seven distinct claims across the drills')
