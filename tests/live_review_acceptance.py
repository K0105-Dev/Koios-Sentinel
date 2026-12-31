"""Explicit live acceptance. Sends one synthetic monthly summary using ChatGPT login."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

from koios_sentinel.alerts import Alerts
from koios_sentinel.events import new_report, finish_report
from koios_sentinel.review import CodexReviewer, ReviewQueue, validate_response
from koios_sentinel.store import Store
from koios_sentinel.system_snapshot import CHECKS


def main():
    with tempfile.TemporaryDirectory(prefix='koios-live-fixture-') as tmp:
        store = Store(Path(tmp))
        queue = ReviewQueue(store)
        event = new_report('monthly_review', CHECKS, 'checks')
        event['coverage'].update(checked=4, discovered=5)
        event['skipped'] = [dict(path='firewall', reason='fixture-private-reason')]
        event['changed_checks'] = ['startup']
        event['observations'] = {
            name: dict(status='unavailable' if name == 'firewall' else 'partial',
                       data={'path': 'fixture-private-name'}) for name in CHECKS}
        event['findings'] = [dict(kind='configuration_drift', check='startup', summary='fixture-private-text')]
        store.save(finish_report(event))
        payload = queue.export(event['id'])['report']
        if 'fixture-private' in json.dumps(payload):
            raise RuntimeError('Synthetic private value reached export')
        queue.configure(True)
        # Run the signed-in provider in a private network namespace, then move the isolated queue clock past cooldown.
        failed = queue.run(CodexReviewer(timeout=12, offline=True))
        if failed[0].get('error') not in ('timed_out', 'provider_failed') or queue.claim() is not None:
            raise RuntimeError('Provider failure or cooldown not recorded')
        print('Offline retry held:', failed[0]['error'], flush=True)
        future = datetime.now(timezone.utc) + timedelta(minutes=6)
        with patch('koios_sentinel.review.utcnow', return_value=future.isoformat()), patch('koios_sentinel.review.datetime', wraps=datetime) as clock:
            clock.now.return_value = future
            result = ReviewQueue(store).run()
        if not result or result[0]['state'] != 'reviewed':
            raise RuntimeError('Live synthetic review failed: ' + str(result))
        row = queue.items()[0]
        review = validate_response(row['result'], event['id'])
        alerts = Alerts(store).items()
        if row['attempts'] != 2 or len(alerts) != 1 or alerts[0]['kind'] != 'monthly_review':
            raise RuntimeError('Missing retry or monthly alert')
        print(json.dumps({'attempts': row['attempts'], 'state': row['state'], 'risk': review['risk'],
                          'next_step': review['next_step'], 'alerts': len(alerts)}))


if __name__ == '__main__':
    main()
