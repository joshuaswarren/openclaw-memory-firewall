from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lab'))
from namespace import BWRAP, PROBE_CMD, UNSHARE, UNSHARE_NET, NamespaceError, select_namespace


class NamespaceTest(unittest.TestCase):
    def test_plain_unshare_wins_when_the_kernel_allows_it(self):
        calls = []

        def probe(argv):
            calls.append(argv)
            return 0

        self.assertEqual(select_namespace(probe, 1000, False, 1, True), UNSHARE)
        self.assertEqual(calls, [UNSHARE + PROBE_CMD])

    def test_spark_restriction_uses_distro_bwrap_when_permitted(self):
        def probe(argv):
            return 0 if argv[0] == 'bwrap' else 1

        self.assertEqual(select_namespace(probe, 1000, False, 1, True), BWRAP)
        self.assertIn('CAP_NET_ADMIN', BWRAP)
        self.assertIn('CAP_SETPCAP', BWRAP)

    def test_spark_without_bwrap_suggests_docker_not_sysctl(self):
        with self.assertRaises(NamespaceError) as caught:
            select_namespace(lambda argv: 1, 1000, False, 1, False)
        message = str(caught.exception)
        self.assertIn('DGX Spark', message)
        self.assertIn('--docker', message)
        self.assertIn('will not change', message)
        self.assertNotIn('sysctl -w', message)

    def test_spark_with_confined_bwrap_names_docker_fallback(self):
        with self.assertRaises(NamespaceError) as caught:
            select_namespace(lambda argv: 1, 1000, False, 1, True)
        message = str(caught.exception)
        self.assertIn('confines /usr/bin/bwrap', message)
        self.assertIn('--docker', message)
        self.assertNotIn('Install the distro bubblewrap', message)

    def test_host_root_is_refused(self):
        with self.assertRaises(NamespaceError) as caught:
            select_namespace(lambda argv: 0, 0, False, 0, True)
        self.assertIn('root', str(caught.exception))

    def test_container_root_uses_net_namespace_only(self):
        self.assertEqual(select_namespace(lambda argv: 0, 0, True, 1, False), UNSHARE_NET)


if __name__ == '__main__':
    unittest.main()
