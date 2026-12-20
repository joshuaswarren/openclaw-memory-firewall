import concurrent.futures
import http.client
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lab'))
from start import Lab, ThreadingHTTPServer, handler


class ConsoleTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lab = Lab(None, Path(tmp.name))
        self.http = ThreadingHTTPServer(('127.0.0.1', 0), handler(self.lab))
        threading.Thread(target=self.http.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        self.headers = {'X-Demo-Token': self.lab.state['csrf'], 'Content-Type': 'application/json'}

    def request(self, path='/api/heal', method='POST', body=b'{}', headers=None):
        conn = http.client.HTTPConnection(*self.http.server_address, timeout=3)
        try:
            conn.request(method, path, body, headers if headers is not None else self.headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_state_and_assets(self):
        status, data = self.request('/api/state', 'GET')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)['phase'], 'running')
        for path in ['/', '/app.js', '/style.css']:
            self.assertEqual(self.request(path, 'GET')[0], 200)
        for path in ['/../demo.sh', '/fixture/invoice.json', '/api/heal']:
            self.assertEqual(self.request(path, 'GET')[0], 404)

    def test_request_validation(self):
        self.assertEqual(self.request(headers={})[0], 403)
        for key, value in [('Origin', 'http://invalid.test'), ('Host', 'invalid.test'), ('X-Demo-Token', 'x')]:
            self.assertEqual(self.request(headers={**self.headers, key: value})[0], 403)
        self.assertEqual(self.request(body=b'{"replace":true}')[0], 400)
        self.assertEqual(self.request('/api/reset')[0], 404)
        self.assertEqual(self.request()[0], 409)

    def test_exactly_one_heal(self):
        self.lab.update(phase='review')
        called = threading.Event()
        with patch.object(self.lab, 'heal', side_effect=called.set) as heal:
            with concurrent.futures.ThreadPoolExecutor(4) as pool:
                results = list(pool.map(lambda _: self.request()[0], range(4)))
            self.assertEqual(sorted(results), [202, 409, 409, 409])
            self.assertTrue(called.wait(timeout=2))
            heal.assert_called_once()
        self.assertEqual(self.lab.state['phase'], 'healing')


if __name__ == '__main__':
    unittest.main()
