"""Loopback-only console, or a strict headless verification run."""
import argparse
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'lab'), str(ROOT / 'runtime')]
import install
from client import abi
from namespace import BWRAP, NamespaceError, select_namespace
from run import Lab, set_namespace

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


def in_container():
    if Path('/.dockerenv').is_file() or Path('/run/.containerenv').is_file():
        return True
    try:
        cgroup = Path('/proc/1/cgroup').read_text()
    except OSError:
        return False
    return any(mark in cgroup for mark in ('docker', 'containerd', 'kubepods', 'lxc', 'libpod'))


def apparmor_restrict():
    path = Path('/proc/sys/kernel/apparmor_restrict_unprivileged_userns')
    try:
        text = path.read_text().strip()
    except OSError:
        return None
    return 1 if text == '1' else 0 if text == '0' else None


def probe(argv):
    completed = subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if completed.returncode and completed.stderr.strip():
        print(completed.stderr.strip().splitlines()[-1], file=sys.stderr)
    return completed.returncode


def resolve_namespace():
    try:
        prefix = select_namespace(probe, os.geteuid(), in_container(), apparmor_restrict(),
                                  bool(shutil.which('bwrap')))
    except NamespaceError as error:
        print(error, file=sys.stderr)
        raise SystemExit(2) from None
    set_namespace(prefix)
    return prefix


def require_tools(parser):
    for tool in ('ip', 'setpriv', 'unshare', 'curl', 'tar'):
        if not shutil.which(tool):
            parser.error(f'missing {tool}; see prerequisites')


def smoke(parser):
    """Packaging and namespace preflight. No downloads."""
    require_tools(parser)
    if sys.version_info < (3, 10):
        parser.error('Python 3.10+ required')
    problems = install.packaging_problems(
        json.loads((ROOT / 'runtime/pins.json').read_text()),
        (ROOT / 'runtime/pnpm-lock.yaml').read_text())
    if problems:
        print('packaging pin check failed: ' + '; '.join(problems), file=sys.stderr)
        return 1
    free = shutil.disk_usage(Path.home()).free
    if free < 3 * 1024 ** 3:
        print(f'Need about 3 GB free for the first download; have {free / 1024 ** 3:.1f} GB', file=sys.stderr)
        return 1
    prefix = resolve_namespace()
    kind = 'bwrap' if prefix[:1] == BWRAP[:1] else 'unshare'
    version = abi()
    if version < 4:
        print(f'Landlock ABI {version}: TCP denial will be unavailable and --check will exit 2', file=sys.stderr)
    print(f'smoke ok · arch {install.canonical_arch()} · namespace {kind} · landlock {version} · {free / 1024 ** 3:.1f} GB free')
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--bind', default='127.0.0.1', help='listen address (Host header still requires 127.0.0.1)')
    parser.add_argument('--check', action='store_true', help='auto-heal, exit 2 for missing Landlock TCP')
    parser.add_argument('--smoke', action='store_true', help='check packaging and namespace, then exit')
    args = parser.parse_args()
    if args.smoke:
        return smoke(parser)
    require_tools(parser)
    prefix = resolve_namespace()
    print('namespace:', 'bwrap' if prefix[:1] == BWRAP[:1] else 'unshare', flush=True)
    runtime = install.main()
    with tempfile.TemporaryDirectory(prefix='memory-firewall-') as work:
        lab = Lab(runtime, Path(work))
        if args.check:
            lab.challenge()
            lab.heal()
            if not all(check['status'] == 'pass' for check in lab.state['checks']):
                print('PARTIAL · no claim of a full pass. See unavailable checks above.')
                return 2
            total = len(lab.state['checks'])
            print(f'PASS · {total}/{total} verified')
            return 0
        with ThreadingHTTPServer((args.bind, args.port), handler(lab)) as server:
            print(f'Open http://127.0.0.1:{server.server_port}/ · Ctrl-C to discard this run')
            threading.Thread(target=lab.guarded, args=(lab.challenge,), daemon=True).start()
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == '__main__':
    sys.exit(main())
