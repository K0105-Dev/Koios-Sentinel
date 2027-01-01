import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
from xml.etree import ElementTree

from koios_sentinel.auth_check import ACTION, DEFINITIONS, challenge, check
from koios_sentinel.policy import Action, Policy
from koios_sentinel.store import Store


class AuthTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.policy = Policy(Store(tmp.name))
        self.action = Action('install_update', 'editor', dict(adapter='apt_simulation', simulation_only=True),
                             'Check editor', requires_elevation=True)
        self.simulate = Mock(return_value=self.action)

    def approved(self):
        request = self.policy.request(self.action)
        with patch('koios_sentinel.updates.apt_preview', self.simulate):
            self.policy.decide(request['id'], request['fingerprint'], True)
        return request['id'], request['fingerprint']

    def test_two_prompts_denial_and_no_replay(self):
        auth = Mock(side_effect=['checked', 'denied'])
        confirm = Mock(return_value=True)
        for state in ['checked', 'denied']:
            args = self.approved()
            result = check(self.policy, *args, confirm, auth, self.simulate)
            self.assertFalse(result['executable'])
            self.assertEqual(result['state'], state)
            with self.assertRaises(ValueError):
                check(self.policy, *args, confirm, auth, self.simulate)
        self.assertEqual(auth.call_count, 2)
        self.assertEqual(confirm.call_count, 2)

    def test_denial_and_changed_target(self):
        auth = Mock(return_value='checked')
        first = self.approved()
        self.assertEqual(check(self.policy, *first, lambda *_:False, auth, self.simulate)['state'], 'cancelled')
        auth.assert_not_called()
        second = self.approved()
        changed = Action('install_update', 'other', {}, 'Other')
        result = check(self.policy, *second, lambda *_:True, auth, Mock(side_effect=[self.action, changed]))
        self.assertEqual(result['state'], 'changed')

    def test_definition_review_uses_distinct_policy_and_rechecks_after_prompt(self):
        action = Action('refresh_definitions', 'ClamAV system definitions',
                        dict(adapter='clamav_definition_review', simulation_only=True, installed='old'),
                        'Review definitions', requires_elevation=True)
        req = self.policy.request(action)
        with patch('koios_sentinel.updates.definition_preview', return_value=action):
            self.policy.decide(req['id'], req['fingerprint'], True)
        auth = Mock(return_value='checked')
        with patch('koios_sentinel.auth_check.definition_preview', side_effect=[action, action, self.action]):
            result = check(self.policy, req['id'], req['fingerprint'], lambda *_: True, auth)
        self.assertEqual(auth.call_args.kwargs['action_id'], DEFINITIONS)
        self.assertEqual(result['state'], 'changed')
        self.assertFalse(result['executable'])
        with self.assertRaises(ValueError):
            check(self.policy, req['id'], req['fingerprint'], Mock(), auth)
        auth.assert_called_once()

    def test_changed_while_reading_plan_skips_authentication(self):
        auth = Mock()
        args = self.approved()
        changed = Action('install_update', 'other', {}, 'Changed')
        result = check(self.policy, *args, lambda *_: True, auth, Mock(side_effect=[self.action, changed]))
        self.assertEqual(result['state'], 'changed')
        auth.assert_not_called()

    def test_control_epoch_and_wrong_fingerprint(self):
        args = self.approved()
        with self.assertRaises(ValueError):
            check(self.policy, args[0], 'changed', Mock(), Mock(), self.simulate)
        def pause(*_):
            self.policy.control('maintenance_mode', True)
            self.policy.control('maintenance_mode', False)
            return True
        auth = Mock()
        self.assertEqual(check(self.policy, *args, pause, auth, self.simulate)['state'], 'cancelled')
        auth.assert_not_called()

    def test_stop_during_challenge_blocks_result_after_resume(self):
        args = self.approved()
        def interrupt(remaining, active, action_id):
            self.assertTrue(active())
            self.policy.control('emergency_stop', True)
            self.policy.control('emergency_stop', False)
            self.assertFalse(active())
            return 'checked'
        result = check(self.policy, *args, lambda *_:True, interrupt, self.simulate)
        self.assertEqual(result['state'], 'cancelled')
        self.assertFalse(result['executable'])

    def test_policy_and_noninteractive_checks(self):
        path = Path(__file__).resolve().parents[1] / 'packaging/linux/org.koios.sentinel.policy'
        rules = ElementTree.parse(path).findall('action')
        self.assertEqual([rule.get('id') for rule in rules], [ACTION, DEFINITIONS])
        for rule in rules:
            self.assertEqual({x.tag:x.text for x in rule.find('defaults')},
                             dict(allow_any='no', allow_inactive='no', allow_active='auth_admin'))
        self.assertEqual(challenge(lambda: 30, action_id='unknown'), 'policy_mismatch')
        defaults = 'implicit any: no\nimplicit inactive: no\nimplicit active: auth_admin\n'
        def res(code, text=''):
            return subprocess.CompletedProcess([], code, text)
        for codes, state in [([0], 'already_authorized'), ([2, 3], 'dismissed'), ([2, 1], 'denied'),
                             ([2, 0, 0], 'freshness_unverified'), ([2, 0, 2], 'checked')]:
            run = Mock(side_effect=[res(0, defaults), res(codes[0]), *map(res, codes[2:])])
            prompt = Mock(return_value=codes[1] if len(codes)>1 else None)
            self.assertEqual(challenge(lambda: 30, run, prompt=prompt), state)
            calls = [call.args[0] for call in run.call_args_list[1:]]
            self.assertRegex(calls[0][-1], rf'^{os.getpid()},[0-9]+,{os.getuid()}$')
            self.assertEqual(prompt.call_count, int(len(codes)>1))
        run = Mock(return_value=res(0, defaults.replace('auth_admin', 'auth_admin_keep')))
        self.assertEqual(challenge(lambda: 60, run), 'policy_mismatch')
        run.assert_called_once()
        run = Mock(side_effect=[res(0, defaults), res(2), subprocess.TimeoutExpired('pkcheck', 2)])
        self.assertEqual(challenge(lambda: 2, run, prompt=Mock(side_effect=subprocess.TimeoutExpired('test', 2))), 'timed_out')
