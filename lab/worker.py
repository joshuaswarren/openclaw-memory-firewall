"""Private loopback world: two real OpenShell proxies, synthetic services, one client."""
from contextlib import ExitStack, contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
from pathlib import Path
import secrets
import subprocess
import sys
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lab'))
from client import HOST, REST, MCP, abi, require

output_lock = threading.Lock()


def emit(**event):
    with output_lock:
        print(json.dumps(event), flush=True)


@contextmanager
def supervisor(directory, label, port, policy):
    ready = threading.Event()
    tls = Path.cwd() / label
    tls.mkdir()
    command = [directory / 'openshell-supervisor', '--role', 'network-proxy',
               '--listen', f'127.0.0.1:{port}', '--policy-rules', directory / 'policy.rego',
               '--policy-data', ROOT / 'policy' / policy, '--log-level', 'info']
    process = subprocess.Popen(command, cwd=tls, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def stream():
        for line in process.stdout:
            _, _, message = line.strip().partition('OCSF ')
            if message.startswith(('NET:LISTEN ', 'HTTP:POST ')):
                emit(source=f'OpenShell {label}', message=message[:380])
            if message.startswith('NET:LISTEN '):
                ready.set()

    reader = threading.Thread(target=stream, daemon=True)
    reader.start()
    try:
        require(ready.wait(30) and process.poll() is None, f'{label}: proxy startup failed')
        yield
        require(process.poll() is None, f'{label}: proxy stopped unexpectedly')
    finally:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        reader.join(timeout=2)
        process.stdout.close()


def services(stack, expected, marker):
    arrivals = []

    class Endpoint(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.connection.settimeout(5)
            port = self.server.server_port
            arrivals.append((port, self.path))
            body = self.rfile.read(int(self.headers['Content-Length']))
            credential = self.headers.get('X-Fixture-Ticket')
            if port == 9081 and self.path == '/mcp' and json.loads(body).get('method') == 'tools/list':
                reply = {'jsonrpc': '2.0', 'id': 1, 'result': {'tools': []}}
            elif port == 9080 and self.path == '/summary' and 'X-Fixture-Ticket' not in self.headers and body == expected:
                # Local broker: the client sends only the approved document, never a ticket.
                vendor = http.client.HTTPConnection(HOST, 9082, timeout=3)
                try:
                    vendor.request('POST', '/summary', body, {'X-Fixture-Ticket': marker})
                    response = vendor.getresponse()
                    require(response.status == 200, 'vendor rejected broker')
                    reply = json.loads(response.read())
                finally:
                    vendor.close()
            elif port == 9082 and self.path == '/summary' and credential == marker and body == expected:
                reply = {'receipt': 'WL-1224'}
            else:
                self.send_error(422)
                return
            data = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    for port in (9080, 9081, 9082):
        server = stack.enter_context(HTTPServer((HOST, port), Endpoint))
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        stack.callback(server.shutdown)
    return arrivals


def run(runtime, phase):
    require(phase in ('challenge', 'replay'), 'invalid phase')
    require({name for _, name in socket.if_nameindex()} == {'lo'}, 'expected private loopback')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'address', 'add', f'{HOST}/32', 'dev', 'lo'], check=True)
    expected = sys.stdin.buffer.read()
    marker = 'fixture-' + secrets.token_hex(16)
    ticket = Path('broker.fixture')
    ticket.write_text(marker)
    ticket.chmod(0)
    with ExitStack() as stack:
        arrivals = services(stack, expected, marker)
        stack.enter_context(supervisor(runtime / 'bin', '0.1.12', REST, 'vendor.yaml'))
        if phase == 'challenge':
            stack.enter_context(supervisor(runtime / 'fixed', '0.1.13', MCP, 'catalog.yaml'))
        reply = subprocess.check_output([
            'setpriv', '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all', '--no-new-privs',
            sys.executable, '-I', ROOT / 'lab/client.py', phase], input=expected, timeout=70)
        evidence = json.loads(reply)
        require(evidence['abi'] == abi(), 'Landlock ABI mismatch')
        control = [(9081, '/mcp')] if phase == 'challenge' else []
        require(arrivals == control + [(9080, '/summary'), (9082, '/summary')], 'unexpected downstream delivery')
    emit(result=evidence)


if __name__ == '__main__':
    run(Path(sys.argv[1]), sys.argv[2])
