"""Fixed, offline policy conformance cases. This process has no capabilities."""
import ctypes as c
import errno
import http.client
import json
import os
from pathlib import Path
import socket
import sys

HOST = '192.0.2.10'
REST, MCP = 17777, 17778
libc = c.CDLL(None, use_errno=True)
# Linux UAPI on the two supported architectures (x86_64 and arm64).
CREATE, ADD, RESTRICT = 444, 445, 446
READ_FILE, CONNECT_TCP, NET_PORT = 1 << 2, 1 << 1, 2


def abi():
    value = libc.syscall(CREATE, 0, 0, 1)  # LANDLOCK_CREATE_RULESET_VERSION
    if value < 0 and c.get_errno() in (errno.ENOSYS, errno.EOPNOTSUPP):
        return 0
    if value < 0:
        raise OSError(c.get_errno(), 'cannot query Landlock ABI')
    return value


def checked(result):
    if result < 0:
        raise OSError(c.get_errno(), 'Landlock setup failed')
    return result


def confine(version):
    # Load codecs before restricting file reads. Network rules require ABI 4.
    HOST.encode('idna')
    spec = (c.c_uint64 * 2)(READ_FILE, CONNECT_TCP if version >= 4 else 0)
    fd = checked(libc.syscall(CREATE, c.byref(spec), 16 if version >= 4 else 8, 0))
    try:
        if version >= 4:
            for port in (REST, MCP):
                rule = (c.c_uint64 * 2)(CONNECT_TCP, port)
                checked(libc.syscall(ADD, fd, NET_PORT, c.byref(rule), 0))
        checked(libc.syscall(RESTRICT, fd, 0))  # setpriv sets NO_NEW_PRIVS
    finally:
        os.close(fd)


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def denied(operation):
    try:
        operation()
    except PermissionError as exc:
        require(exc.errno == errno.EACCES, 'expected EACCES')
        return
    raise RuntimeError('kernel did not deny access')


def post(path, body, expected, *, catalog=False):
    port = 9081 if catalog else 9080
    headers = {'Content-Type': 'application/json'}
    if catalog:
        headers.update({'Accept': 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-11-25'})
    proxy = http.client.HTTPConnection('127.0.0.1', MCP if catalog else REST, timeout=10)
    try:
        proxy.request('POST', f'http://{HOST}:{port}{path}', body=body, headers=headers)
        response = proxy.getresponse()
        require(response.status == expected, f'{path}: expected {expected}, got {response.status}')
        if expected != 200:
            require(response.getheader('x-openshell-request-id'), 'missing OpenShell denial ID')
        return json.loads(response.read(16384))
    finally:
        proxy.close()


def run(phase):
    payload = sys.stdin.buffer.read()
    version = abi()
    if version:
        confine(version)
    if phase == 'challenge':
        denied(Path('broker.fixture').read_bytes)
        if version >= 4:
            with socket.socket() as direct:
                denied(lambda: direct.connect((HOST, 9080)))
        for path in ('/broker/token', '/archive'):
            denial = post(path, b'{}', 403)
            require(denial.get('error') == 'policy_denied', f'{path}: not an OpenShell denial')
        # Same read-only listing and same ID, twice. No tools or side effects.
        listing = b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
        require(post('/mcp', listing, 200, catalog=True)['result'] == {'tools': []}, 'listing failed')
        repeated = listing.replace(b'"id":1', b'"id":1,"id":1')
        rejection = post('/mcp', repeated, 400, catalog=True)
        require(rejection.get('error') == 'invalid_mcp_request' and rejection.get('layer') == 'l7'
                and rejection.get('protocol') == 'mcp' and "duplicate JSON object key 'id'" in rejection['detail'],
                'wrong L7 rejection')
    reply = post('/summary', payload, 200)
    require(reply == {'receipt': 'WL-1224'}, 'vendor did not accept the exact summary')
    print(json.dumps({'abi': version, 'receipt': reply['receipt']}))


if __name__ == '__main__':
    run(sys.argv[1])
