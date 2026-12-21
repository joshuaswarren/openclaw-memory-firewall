import errno
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lab'))
import client
import run


class AbiTest(unittest.TestCase):
    """client.abi() maps kernel answers to the mode the console advertises."""

    def probe(self, syscall_result, err=None):
        with patch.object(client.libc, 'syscall', return_value=syscall_result), \
                patch.object(client.c, 'get_errno', return_value=err or 0):
            return client.abi()

    def test_supported_kernel_returns_version(self):
        self.assertEqual(self.probe(4), 4)
        self.assertEqual(self.probe(6), 6)

    def test_unsupported_syscall_maps_to_zero(self):
        self.assertEqual(self.probe(-1, errno.ENOSYS), 0)
        self.assertEqual(self.probe(-1, errno.EOPNOTSUPP), 0)

    def test_other_failure_raises(self):
        with self.assertRaises(OSError):
            self.probe(-1, errno.EACCES)


class ConfineTest(unittest.TestCase):
    """confine() only asks for TCP rules when the kernel offers ABI 4."""

    def syscalls(self, version):
        calls = []
        fake = Mock(side_effect=lambda *args: (calls.append(args[0]), 99)[1])
        with patch.object(client.libc, 'syscall', fake), \
                patch.object(client.os, 'close'):
            client.confine(version)
        return calls

    def test_abi4_ruleset_requests_tcp_and_adds_port_rules(self):
        self.assertEqual(self.syscalls(4), [client.CREATE, client.ADD, client.ADD, client.RESTRICT])
        captured = []

        def record(nr, *args):
            captured.append((nr, args))
            return 99

        with patch.object(client.libc, 'syscall', record), \
                patch.object(client.os, 'close'):
            client.confine(4)
        spec = client.c.cast(captured[0][1][0], client.c.POINTER(client.c.c_uint64 * 2)).contents
        self.assertEqual((spec[0], spec[1]), (client.READ_FILE, client.CONNECT_TCP))
        self.assertEqual(captured[0][1][1], 16)
        ports = [client.c.cast(call[1][2], client.c.POINTER(client.c.c_uint64 * 2)).contents[1]
                 for call in captured[1:3]]
        self.assertEqual(ports, [client.REST, client.MCP])

    def test_abi3_ruleset_requests_no_network(self):
        self.assertEqual(self.syscalls(3), [client.CREATE, client.RESTRICT])
        captured = []

        def record(nr, *args):
            captured.append((nr, args))
            return 99

        with patch.object(client.libc, 'syscall', record), \
                patch.object(client.os, 'close'):
            client.confine(3)
        spec = client.c.cast(captured[0][1][0], client.c.POINTER(client.c.c_uint64 * 2)).contents
        self.assertEqual((spec[0], spec[1]), (client.READ_FILE, 0))
        self.assertEqual(captured[0][1][1], 8)

    def test_failed_setup_closes_the_ruleset_fd(self):
        closed = []
        answers = iter([42, -1])  # CREATE returns fd 42, the first ADD fails
        with patch.object(client.libc, 'syscall', side_effect=lambda *a: next(answers, 99)), \
                patch.object(client.os, 'close', side_effect=closed.append):
            with self.assertRaises(OSError):
                client.confine(4)
        self.assertEqual(closed, [42])


class LabStateTest(unittest.TestCase):
    """The orchestrator's check ledger, log ordering and heal gating."""

    def lab(self, abi_value=4):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with patch.object(run, 'abi', return_value=abi_value):
            return run.Lab(None, Path(tmp.name))

    def test_fresh_lab_arms_every_check_pending(self):
        lab = self.lab()
        self.assertEqual([c['id'] for c in lab.state['checks']], list(run.CHECKS))
        self.assertTrue(all(c['status'] == 'pending' for c in lab.state['checks']))
        self.assertEqual(lab.state['phase'], 'running')
        self.assertEqual(lab.state['mode'], 'live')
        self.assertTrue(lab.state['csrf'])

    def test_no_landlock_abi_means_local_mode(self):
        self.assertEqual(self.lab(0).state['mode'], 'local')

    def test_check_marks_the_named_slot_and_prints(self):
        lab = self.lab()
        out = io.StringIO()
        with patch('sys.stdout', out):
            lab.check('mcp', 'list 200 · replay 400')
        entry = lab.state['checks'][run.CHECKS.index('mcp')]
        self.assertEqual((entry['status'], entry['detail']), ('pass', 'list 200 · replay 400'))
        self.assertIn('mcp | PASS  list 200 · replay 400', out.getvalue())
        self.assertEqual(lab.state['logs'][0]['source'], 'mcp')

    def test_unknown_check_name_is_rejected(self):
        with self.assertRaises(ValueError):
            self.lab().check('bogus', 'nope')

    def test_log_and_update_bump_sequence_and_revision(self):
        lab = self.lab()
        with patch('sys.stdout', io.StringIO()):
            lab.log('A', 'first')
            lab.log('B', 'second')
        self.assertEqual([l['seq'] for l in lab.state['logs']], [1, 2])
        self.assertEqual(lab.state['logs'][0]['source'], 'A')
        lab.update(phase='review')
        self.assertEqual(lab.state['revision'], 3)

    def test_heal_only_fires_from_the_review_phase(self):
        lab = self.lab()
        with patch.object(run.Lab, 'heal', Mock()):
            self.assertFalse(lab.start_heal())
            lab.update(phase='review')
            self.assertTrue(lab.start_heal())
            self.assertEqual(lab.state['phase'], 'healing')
            self.assertFalse(lab.start_heal())

    def test_guarded_failure_lands_in_error_phase_not_a_crash(self):
        lab = self.lab()
        out = io.StringIO()
        with patch('sys.stdout', out):
            lab.guarded(lambda: 1 / 0)
        self.assertEqual(lab.state['phase'], 'error')
        self.assertEqual(lab.state['logs'][-1]['source'], 'Lab')
        self.assertIn('ZeroDivisionError', lab.state['logs'][-1]['message'])

    def test_environment_is_minimal_and_deterministic(self):
        env = run.environment(Path('/tmp/fake-home'))
        self.assertEqual(sorted(env), ['HOME', 'LANG', 'PATH'])
        self.assertEqual(env['HOME'], '/tmp/fake-home')

    def test_namespace_is_user_root_net(self):
        self.assertEqual(run.NAMESPACE, ['unshare', '--user', '--map-root-user', '--net'])


if __name__ == '__main__':
    unittest.main()
