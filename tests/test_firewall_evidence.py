import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from koios_sentinel.incidents import Incidents, firewall_evidence
from koios_sentinel.store import Store, redacted


def journal(*lines):
    return dict(ok=True, text='\n'.join(json.dumps({'MESSAGE': '[UFW BLOCK] ' + line}) for line in lines))


class FirewallTests(unittest.TestCase):
    def test_only_local_outbound_exact_peer(self):
        runner = Mock(return_value=journal(
            'IN= OUT=eth0 SRC=::1 DST=2001:db8::1 PROTO=TCP DPT=443',
            'IN=eth0 OUT= SRC=2001:db8::1 DST=::1',
            'IN=eth0 OUT=eth1 DST=2001:db8::1',
            'IN= OUT=eth0 DST=2001:db8::11',
            'IN= OUT=eth0 DST=::1 PROTO=ICMP [SRC=::1 DST=2001:db8::1 ]'))
        self.assertEqual(firewall_evidence('2001:0db8::1', runner), {'ufw_outbound': 1})
        self.assertNotIn('2001:', str(runner.call_args))
        for alias in (None, 'printer.local', 'fe80::1%eth0', '--help'):
            self.assertEqual(firewall_evidence(alias, runner), {})
        runner.assert_called_once()

    def test_no_access_empty_or_invalid_is_unknown(self):
        for result in (dict(ok=False), journal(), journal('IN= OUT=eth0'), dict(ok=True, text='invalid')):
            self.assertEqual(firewall_evidence('192.0.2.1', lambda argv: result), {'ufw_outbound': None})

    def test_recheck_retains_history_without_leaking_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            inc = Incidents(Store(Path(tmp)), lambda: dict(network='link_up', memory_pressure=False))
            with patch('koios_sentinel.incidents.firewall_evidence', return_value={'ufw_outbound':1}):
                first = inc.record('File sharing', 'connection', '192.0.2.1')
            self.assertIn('sending application is unknown', first['findings'][0]['summary'])
            self.assertNotIn('192.0.2.1', json.dumps(redacted(first)))
            again = inc.recheck(first['id'], lambda argv: journal('IN= OUT=private0 DST=192.0.2.10'))
            self.assertEqual(again['previous_values']['ufw_outbound'], 1)
            self.assertEqual(again['evidence']['ufw_outbound'], 0)
            self.assertNotIn('private0', json.dumps(again))
