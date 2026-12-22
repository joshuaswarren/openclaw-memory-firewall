import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lab'))
import policy_diff

VENDOR = (ROOT / 'policy/vendor.yaml').read_text()
BOUNDARY = (ROOT / 'policy/boundary.yaml').read_text()
DOMAINS = sorted(policy_diff.DOMAINS)


def answer(result, counterexample=None):
    return {
        'result': result,
        'exit_code': 1 if result == 'exceeds_boundary' else 0,
        'coverage': {'domains': DOMAINS},
        'counterexample': counterexample,
    }


class ParseTest(unittest.TestCase):
    def test_parses_the_shipped_vendor_policy(self):
        policy = policy_diff.parse_policy(VENDOR)
        self.assertEqual(policy['version'], 1)
        self.assertEqual(policy['filesystem_policy']['read_only'], ['/usr'])
        self.assertEqual(policy['landlock']['compatibility'], 'hard_requirement')
        endpoint = policy['network_policies']['summary']['endpoints'][0]
        self.assertEqual((endpoint['host'], endpoint['port'], endpoint['protocol'], endpoint['enforcement']),
                         ('192.0.2.10', 9080, 'rest', 'enforce'))
        self.assertEqual(endpoint['rules'], [{'allow': {'method': 'POST', 'path': '/summary'}}])

    def test_parses_the_shipped_boundary_policy(self):
        policy = policy_diff.parse_policy(BOUNDARY)
        self.assertEqual(policy['filesystem_policy']['read_only'], ['/usr', '/etc'])
        rules = policy['network_policies']['summary']['endpoints'][0]['rules']
        self.assertEqual([rule['allow']['path'] for rule in rules], ['/summary', '/receipt'])

    def test_trailing_comments_yield_identical_diff(self):
        commented = VENDOR.replace('path: /summary }', 'path: /summary } # allow summary only\n')
        commented = commented.replace('version: 1', 'version: 1 # schema v1')
        self.assertEqual(
            policy_diff.diff(policy_diff.parse_policy(commented), policy_diff.parse_policy(BOUNDARY)),
            policy_diff.diff(policy_diff.parse_policy(VENDOR), policy_diff.parse_policy(BOUNDARY)),
        )

    def test_rejects_malformed_documents(self):
        with self.assertRaises(ValueError):
            policy_diff.parse_policy('')
        with self.assertRaises(ValueError):
            policy_diff.parse_policy('  key: value\nflat: nope\n')
        with self.assertRaises(ValueError):
            policy_diff.parse_policy('- scalar\n- list\n')
        with self.assertRaisesRegex(ValueError, 'duplicate key'):
            policy_diff.parse_policy('version: 1\nversion: 2\n')

    def test_rejects_unknown_nested_policy_fields(self):
        bad = policy_diff.parse_policy(VENDOR)
        bad['filesystem_policy']['exec_only'] = ['/bin']
        with self.assertRaisesRegex(ValueError, 'unsupported filesystem_policy'):
            policy_diff.grants(bad)


class GrantDiffTest(unittest.TestCase):
    def test_shipped_policy_has_zero_excess_over_the_boundary(self):
        vendor = policy_diff.parse_policy(VENDOR)
        boundary = policy_diff.parse_policy(BOUNDARY)
        delta = policy_diff.diff(vendor, boundary)
        self.assertEqual(delta['excess'], [])
        self.assertEqual(delta['headroom'], [
            ['filesystem', 'read_only', '/etc'],
            ['network_rest', '192.0.2.10', 9080, 'rest', 'POST', '/receipt'],
        ])
        self.assertEqual(delta['shared'], 5)

    def test_reverse_diff_is_the_same_two_boundary_grants(self):
        delta = policy_diff.diff(policy_diff.parse_policy(BOUNDARY), policy_diff.parse_policy(VENDOR))
        self.assertEqual(delta['excess'], [
            ['filesystem', 'read_only', '/etc'],
            ['network_rest', '192.0.2.10', 9080, 'rest', 'POST', '/receipt'],
        ])
        self.assertEqual(delta['headroom'], [])

    def test_within_control_consumes_exactly_one_boundary_grant(self):
        candidate = policy_diff.parse_policy(policy_diff.within_control(VENDOR))
        delta = policy_diff.diff(candidate, policy_diff.parse_policy(BOUNDARY))
        self.assertEqual(delta['excess'], [])
        self.assertEqual(delta['headroom'], [['filesystem', 'read_only', '/etc']])

    def test_widened_control_is_exactly_one_excess_grant(self):
        control = policy_diff.widened_control(VENDOR)
        delta = policy_diff.diff(policy_diff.parse_policy(control), policy_diff.parse_policy(BOUNDARY))
        self.assertEqual(delta['excess'], [
            ['network_rest', '192.0.2.10', 9080, 'rest', 'POST', '/archive'],
        ])
        self.assertEqual(len(delta['headroom']), 3)

    def test_weakened_landlock_and_enforcement_are_excess_violations(self):
        weak_ll = policy_diff.weakened_landlock_control(VENDOR)
        delta_ll = policy_diff.diff(policy_diff.parse_policy(weak_ll), policy_diff.parse_policy(BOUNDARY))
        self.assertEqual(delta_ll['excess'], [['landlock', 'compatibility', 'best_effort']])
        weak_enf = VENDOR.replace('enforcement: enforce', 'enforcement: audit')
        delta_enf = policy_diff.diff(policy_diff.parse_policy(weak_enf), policy_diff.parse_policy(BOUNDARY))
        self.assertEqual(delta_enf['excess'], [['enforcement', '192.0.2.10', 9080, 'audit']])

    def test_controls_refuse_a_template_that_no_longer_matches(self):
        with self.assertRaises(RuntimeError):
            policy_diff.widened_control('nothing to change here')
        with self.assertRaises(RuntimeError):
            policy_diff.within_control('version: 1\n')


class WitnessTest(unittest.TestCase):
    REST = ['network_rest', '192.0.2.10', 9080, 'rest', 'POST', '/receipt']
    L4 = ['network_l4', '192.0.2.10', 9080, 'rest']
    FS = ['filesystem', 'read_only', '/etc']

    def test_network_rest_witness_matches_host_port_method_and_path(self):
        witness = {'domain': 'network', 'host': '192.0.2.10', 'port': 9080, 'protocol': 'rest',
                   'method': 'POST', 'path': '/receipt'}
        self.assertTrue(policy_diff.witness_matches(self.REST, witness))
        self.assertFalse(policy_diff.witness_matches(self.L4, witness))
        self.assertFalse(policy_diff.witness_matches(self.FS, witness))

    def test_network_l4_witness_matches_the_endpoint_grant(self):
        witness = {'domain': 'network', 'host': '192.0.2.10', 'port': 9080, 'protocol': 'rest'}
        self.assertTrue(policy_diff.witness_matches(self.L4, witness))
        self.assertFalse(policy_diff.witness_matches(self.REST, witness))

    def test_filesystem_witness_matches_the_allowed_path(self):
        self.assertTrue(policy_diff.witness_matches(self.FS, {'domain': 'filesystem', 'path': '/etc'}))
        self.assertFalse(policy_diff.witness_matches(self.FS, {'domain': 'filesystem', 'path': '/root'}))
        self.assertFalse(policy_diff.witness_matches(self.FS, {'domain': 'filesystem'}))
        self.assertFalse(policy_diff.witness_matches(self.FS, {'domain': 'filesystem', 'path': ''}))

    def test_incomplete_network_rest_witness_is_rejected(self):
        self.assertFalse(policy_diff.witness_matches(
            self.REST, {'domain': 'network', 'host': '192.0.2.10', 'port': 9080, 'protocol': 'rest', 'path': '/receipt'}))
        self.assertFalse(policy_diff.witness_matches(
            self.REST, {'domain': 'network', 'host': '192.0.2.10', 'port': 9080, 'protocol': 'rest', 'method': 'POST'}))

    def test_landlock_witness_matches_exact_candidate_mode(self):
        ll = ['landlock', 'compatibility', 'best_effort']
        self.assertTrue(policy_diff.witness_matches(
            ll, {'domain': 'landlock', 'boundary': 'hard_requirement', 'candidate': 'best_effort'}))
        self.assertFalse(policy_diff.witness_matches(
            ll, {'domain': 'landlock', 'boundary': 'hard_requirement', 'candidate': 'hard_requirement'}))
        self.assertFalse(policy_diff.witness_matches(ll, {'domain': 'landlock'}))

    def test_unknown_domain_or_path_never_matches(self):
        self.assertFalse(policy_diff.witness_matches(self.REST, {'domain': 'process'}))
        self.assertFalse(policy_diff.witness_matches(
            self.REST, {'domain': 'network', 'host': '192.0.2.10', 'port': 9080, 'protocol': 'rest',
                        'method': 'POST', 'path': '/archive'}))


class JudgeTest(unittest.TestCase):
    def test_within_answer_requires_zero_excess(self):
        record = policy_diff.judge(VENDOR, BOUNDARY, answer('within_boundary'), 0)
        self.assertEqual((record['result'], record['excess'], record['witnessed']), ('within_boundary', [], []))
        with self.assertRaisesRegex(RuntimeError, 'not within boundary'):
            policy_diff.judge(policy_diff.widened_control(VENDOR), BOUNDARY, answer('within_boundary'), 0)

    def test_exceeds_answer_requires_a_witness_inside_the_excess_set(self):
        witness = {'domain': 'network', 'host': '192.0.2.10', 'port': 9080, 'protocol': 'rest',
                   'method': 'POST', 'path': '/receipt'}
        record = policy_diff.judge(BOUNDARY, VENDOR, answer('exceeds_boundary', witness), 1)
        self.assertEqual(len(record['excess']), 2)
        self.assertEqual(record['witnessed'], [policy_diff.diff(policy_diff.parse_policy(BOUNDARY),
                                                                policy_diff.parse_policy(VENDOR))['excess'][1]])
        stray = dict(witness, path='/archive')
        with self.assertRaisesRegex(RuntimeError, 'not an excess grant'):
            policy_diff.judge(BOUNDARY, VENDOR, answer('exceeds_boundary', stray), 1)

    def test_exceeds_answer_without_a_witness_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, 'missing counterexample'):
            policy_diff.judge(BOUNDARY, VENDOR, answer('exceeds_boundary', None), 1)

    def test_process_exit_code_and_proof_scope_are_enforced(self):
        with self.assertRaisesRegex(RuntimeError, 'unexpected Z3 exit code'):
            policy_diff.judge(VENDOR, BOUNDARY, answer('within_boundary'), 1)
        narrow = answer('within_boundary')
        narrow['coverage']['domains'] = DOMAINS[:-1]
        with self.assertRaisesRegex(RuntimeError, 'proof scope changed'):
            policy_diff.judge(VENDOR, BOUNDARY, narrow, 0)

    def test_unknown_prover_result_is_rejected(self):
        unknown = dict(answer('within_boundary'), result='timeout', exit_code=2)
        with self.assertRaisesRegex(RuntimeError, 'unknown prover result'):
            policy_diff.judge(VENDOR, BOUNDARY, unknown, 2)


FAKE_PROVER = '''#!/usr/bin/env python3
import json, sys
from pathlib import Path
sys.path.insert(0, {lab!r})
import policy_diff as pd
args = sys.argv[1:]
candidate = Path(args[1])
boundary = Path(args[args.index('--boundary') + 1])
delta = pd.diff(pd.parse_policy(candidate.read_text()), pd.parse_policy(boundary.read_text()))
if delta['excess']:
    first = delta['excess'][0]
    if first[0] == 'network_rest':
        witness = dict(domain='network', host=first[1], port=first[2], protocol=first[3],
                       method=first[4], path=first[5])
    elif first[0] == 'landlock':
        witness = dict(domain='landlock', boundary='hard_requirement', candidate=first[2])
    else:
        witness = dict(domain='filesystem', path=first[2])
    answer = dict(result='exceeds_boundary', exit_code=1, coverage=dict(domains=sorted(pd.DOMAINS)),
                  counterexample=witness)
else:
    answer = dict(result='within_boundary', exit_code=0, coverage=dict(domains=sorted(pd.DOMAINS)),
                  counterexample=None)
print(json.dumps(answer))
sys.exit(answer['exit_code'])
'''


class VerifyTest(unittest.TestCase):
    def fake_runtime(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        runtime = Path(tmp.name) / 'runtime'
        (runtime / 'bin').mkdir(parents=True)
        prover = runtime / 'bin/openshell-prover'
        prover.write_text(FAKE_PROVER.format(lab=str(ROOT / 'lab')))
        prover.chmod(prover.stat().st_mode | stat.S_IXUSR)
        home = Path(tmp.name) / 'home'
        home.mkdir()
        return runtime, home

    def test_verify_certifies_all_four_policy_diff_cases(self):
        runtime, home = self.fake_runtime()
        records = policy_diff.verify(runtime, home)
        self.assertEqual(records['shipped']['result'], 'within_boundary')
        self.assertEqual(records['shipped']['excess'], [])
        self.assertEqual(records['within']['result'], 'within_boundary')
        self.assertEqual(len(records['within']['headroom']), len(records['shipped']['headroom']) - 1)
        self.assertEqual(records['reverse']['result'], 'exceeds_boundary')
        self.assertEqual(len(records['reverse']['witnessed']), 1)
        self.assertEqual(records['control']['result'], 'exceeds_boundary')
        self.assertEqual(records['control']['witness']['path'], '/archive')
        self.assertEqual(records['control']['witnessed'][0][-1], '/archive')
        self.assertEqual(records['weak_landlock']['result'], 'exceeds_boundary')
        self.assertEqual(records['weak_landlock']['witness']['domain'], 'landlock')
        self.assertEqual(records['weak_landlock']['witness']['candidate'], 'best_effort')

    def test_verify_candidate_passes_the_prover_arguments(self):
        runtime, home = self.fake_runtime()
        seen = []
        real = policy_diff.subprocess.run

        def spy(argv, **kwargs):
            seen.append(argv)
            return real(argv, **kwargs)

        with patch.object(policy_diff.subprocess, 'run', spy):
            policy_diff.verify_candidate(runtime / 'bin/openshell-prover',
                                         ROOT / 'policy/vendor.yaml', ROOT / 'policy/boundary.yaml')
        self.assertEqual(seen[0][1:], ['check', str(ROOT / 'policy/vendor.yaml'),
                                       '--boundary', str(ROOT / 'policy/boundary.yaml'), '-o', 'json'])

    def test_cli_prints_the_structural_diff(self):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(policy_diff.main([str(ROOT / 'policy/vendor.yaml')]), 0)
        delta = json.loads(out.getvalue())
        self.assertEqual(delta['excess'], [])
        self.assertEqual(len(delta['headroom']), 2)


if __name__ == '__main__':
    unittest.main()
