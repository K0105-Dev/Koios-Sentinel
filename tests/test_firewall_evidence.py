import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from koios_sentinel.incidents import Incidents, peer_evidence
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
        self.assertEqual(peer_evidence('2001:0db8::1', runner), {
            'ufw_outbound': 1, 'ufw_endpoints': [
                dict(peer='2001:db8::1', protocol='TCP', port=443, blocks=1)]})
        self.assertNotIn('2001:', str(runner.call_args))
        for alias in (None, 'printer name', 'fe80::1%eth0', '--help'):
            self.assertEqual(peer_evidence(alias, runner), {})
        runner.assert_called_once()

    def test_endpoint_counts_exclude_invalid_ports_and_private_fields(self):
        prefix = 'IN= OUT=private0 DST=192.0.2.1 SRC=192.0.2.99 SPT=54321 '
        result = journal(*(prefix + tail for tail in (
            'PROTO=TCP DPT=445', 'PROTO=TCP DPT=445', 'PROTO=UDP DPT=445',
            'PROTO=ICMP [SRC=192.0.2.99 DST=192.0.2.1 PROTO=TCP DPT=445 ]',
            'PROTO=TCP DPT=65536', 'PROTO=UDP DPT=0', 'PROTO=TCP DPT=abc')))
        facts = peer_evidence('192.0.2.1', lambda argv: result)
        self.assertEqual(facts, dict(ufw_outbound=7, ufw_endpoints=[
            dict(peer='192.0.2.1', protocol='TCP', port=445, blocks=2),
            dict(peer='192.0.2.1', protocol='UDP', port=445, blocks=1)]))
        with tempfile.TemporaryDirectory() as tmp, patch(
                'koios_sentinel.incidents.peer_evidence', return_value=facts):
            inc = Incidents(Store(Path(tmp)), lambda: dict(network='link_up'))
            report = inc.record('File sharing', 'connection', 'server')
            exported = json.dumps(redacted(report))
            self.assertNotIn('192.0.2.1', exported)
            self.assertNotIn('ufw_endpoints', exported)
            self.assertNotIn('evidence', redacted(report))

    def test_duplicate_log_fields_are_ambiguous(self):
        result = journal('IN= OUT=eth0 DST=192.0.2.1 PROTO=TCP DPT=80 DPT=443')
        self.assertEqual(peer_evidence('192.0.2.1', lambda argv: result), {'ufw_outbound': None})

    def test_no_access_empty_or_invalid_is_unknown(self):
        for result in (dict(ok=False), journal(), journal('IN= OUT=eth0'), dict(ok=True, text='invalid')):
            self.assertEqual(peer_evidence('192.0.2.1', lambda argv: result), {'ufw_outbound': None})

    def test_recheck_retains_history_without_leaking_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            inc = Incidents(Store(Path(tmp)), lambda: dict(network='link_up', memory_pressure=False))
            with patch('koios_sentinel.incidents.peer_evidence', return_value={'ufw_outbound':1}):
                first = inc.record('File sharing', 'connection', '192.0.2.1')
            self.assertIn('sending application is unknown', first['findings'][0]['summary'])
            self.assertNotIn('192.0.2.1', json.dumps(redacted(first)))
            again = inc.recheck(first['id'], lambda argv: journal('IN= OUT=private0 DST=192.0.2.10'))
            self.assertEqual(again['previous_values']['ufw_outbound'], 1)
            self.assertEqual(again['evidence']['ufw_outbound'], 0)
            self.assertNotIn('private0', json.dumps(again))

    def test_hosts_aliases_are_exact_and_addresses_stay_local(self):
        with tempfile.TemporaryDirectory() as tmp:
            hosts = Path(tmp) / 'hosts'
            hosts.write_text('192.0.2.1 server NAS.local # comment\n'
                             '192.0.2.1 nas.local\n2001:db8::1 nas.local.\n'
                             '192.0.2.2 other # nas.local\n')
            runner = Mock(return_value=journal('IN= OUT=eth0 DST=192.0.2.1',
                                               'IN= OUT=eth0 DST=2001:db8::1',
                                               'IN= OUT=eth0 DST=192.0.2.2'))
            self.assertEqual(peer_evidence('Nas.Local.', runner, hosts),
                             {'hosts_addresses': 2, 'ufw_outbound': 2})
            for name in ('nas', 'comment', 'notnas.local'):
                self.assertEqual(peer_evidence(name, runner, hosts), {'hosts_addresses': 0})
            runner.assert_called_once()
            for secret in ('nas.local', '192.0.2.1', '2001:db8::1'):
                self.assertNotIn(secret, str(runner.call_args).lower())

    def test_unavailable_hosts_never_falls_back_to_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            hosts = Path(tmp) / 'hosts'
            runner = Mock()
            for data in (None, b'invalid nas', b'192.0.2.1 nas\x00', b' ' * 1048577):
                if data:
                    hosts.write_bytes(data)
                self.assertEqual(peer_evidence('nas', runner, hosts), {'hosts_addresses': None})
            runner.assert_not_called()

    def test_missing_nameserver_requires_confirmed_absence_of_mapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            inc = Incidents(Store(Path(tmp)), lambda: dict(network='link_up', resolver_configured=False))
            with patch('koios_sentinel.incidents.peer_evidence',
                       side_effect=[{'hosts_addresses': None}, {'hosts_addresses': 0}, {'hosts_addresses': 1}]):
                first = inc.record('File sharing', 'discovery', 'nas')
                self.assertNotIn('nameserver', str(first['findings']))
                second = inc.recheck(first['id'])
                self.assertIn('nameserver', str(second['findings']))
                third = inc.recheck(second['id'])
                self.assertNotIn('nameserver', str(third['findings']))
                self.assertEqual(third['previous_values']['hosts_addresses'], 0)
