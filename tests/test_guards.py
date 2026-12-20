import errno
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lab'))
import client


class GuardsTest(unittest.TestCase):
    def test_file_permission_is_specific(self):
        client.denied(Mock(side_effect=PermissionError(errno.EACCES, 'access denied')))
        with self.assertRaises(RuntimeError):
            client.denied(Mock(side_effect=PermissionError(errno.EPERM, 'operation not permitted')))
        with self.assertRaises(RuntimeError):
            client.denied(Mock(return_value=b'readable'))
        with self.assertRaises(FileNotFoundError):
            client.denied(Mock(side_effect=FileNotFoundError()))

    @patch('client.http.client.HTTPConnection')
    def test_fixture_error_is_not_a_proxy_denial(self, connection):
        reply = connection.return_value.getresponse.return_value
        reply.status = 403
        reply.getheader.return_value = None
        reply.read.return_value = b'{"error":"policy_denied"}'
        with self.assertRaisesRegex(RuntimeError, 'missing OpenShell denial ID'):
            client.post('/archive', b'{}', 403)
        reply.status = 200
        with self.assertRaisesRegex(RuntimeError, 'expected 403'):
            client.post('/archive', b'{}', 403)


if __name__ == '__main__':
    unittest.main()
