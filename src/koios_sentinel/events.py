"""Shared report envelope for local observation modules."""
from datetime import datetime, timezone
import uuid


def new_report(event_type, scope, unit):
    return {'schema_version': 2, 'id': str(uuid.uuid4()), 'event_type': event_type,
            'started_at': datetime.now(timezone.utc).isoformat(), 'scope': list(scope),
            'status': 'failed', 'severity': 'warning',
            'coverage': {'unit': unit, 'discovered': 0, 'checked': 0},
            'findings': [], 'skipped': [], 'errors': []}


def finish_report(report):
    report['finished_at'] = datetime.now(timezone.utc).isoformat()
    if report['errors'] and report['coverage']['checked'] == 0:
        report['status'] = 'failed'
    elif report['skipped'] or report['errors']:
        report['status'] = 'incomplete'
    else:
        report['status'] = 'completed'
    if report['severity'] != 'urgent':
        report['severity'] = 'warning' if report['findings'] or report['status'] != 'completed' else 'info'
    return report
