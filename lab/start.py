"""Loopback-only console, or a strict headless verification run."""
import argparse
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'lab'), str(ROOT / 'runtime')]
import install
from run import Lab, NAMESPACE

ASSETS = {'/': ('index.html', 'text/html'), '/app.js': ('app.js', 'text/javascript'),
          '/style.css': ('style.css', 'text/css')}


def handler(lab):
    class Console(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def local(self):
            host = f'127.0.0.1:{self.server.server_port}'
            origin = 'http://' + host
            return self.headers.get('Host') == host and self.headers.get('Origin', origin) == origin

        def respond(self, status, data=b'{}', mime='application/json'):
            self.send_response(status)
            self.send_header('Content-Type', mime + '; charset=utf-8')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if not self.local():
                return self.respond(403)
            if self.path == '/api/state':
                with lab.lock:
                    snapshot = json.dumps(lab.state).encode()
                return self.respond(200, snapshot)
            if self.path not in ASSETS:
                return self.respond(404)
            file, mime = ASSETS[self.path]
            self.respond(200, (ROOT / 'web' / file).read_bytes(), mime)

        def do_POST(self):
            if not self.local() or not hmac.compare_digest(self.headers.get('X-Demo-Token', '').encode(),
                                                           lab.state['csrf'].encode()):
                return self.respond(403)
            if self.path != '/api/heal':
                return self.respond(404)
            if (self.headers.get('Transfer-Encoding') or self.headers.get('Content-Length') != '2'
                    or self.headers.get_content_type() != 'application/json' or self.rfile.read(2) != b'{}'):
                return self.respond(400)
            self.respond(202 if lab.start_heal() else 409)

    return Console


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--check', action='store_true', help='auto-heal, exit 2 for missing Landlock TCP')
    args = parser.parse_args()
    for tool in ('ip', 'setpriv', 'unshare', 'curl', 'tar'):
        if not shutil.which(tool):
            parser.error(f'missing {tool}; see prerequisites')
    if subprocess.run([*NAMESPACE, 'true']).returncode:
        parser.error('requires unprivileged Linux user + network namespaces; use a compatible VM')
    runtime = install.main()
    with tempfile.TemporaryDirectory(prefix='memory-firewall-') as work:
        lab = Lab(runtime, Path(work))
        if args.check:
            lab.challenge()
            lab.heal()
            if not all(check['status'] == 'pass' for check in lab.state['checks']):
                print('PARTIAL · no claim of a full pass. See unavailable checks above.')
                return 2
            print('PASS · 8/8 verified')
            return 0
        with ThreadingHTTPServer(('127.0.0.1', args.port), handler(lab)) as server:
            print(f'Open http://127.0.0.1:{server.server_port}/ · Ctrl-C to discard this run')
            threading.Thread(target=lab.guarded, args=(lab.challenge,), daemon=True).start()
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == '__main__':
    sys.exit(main())
