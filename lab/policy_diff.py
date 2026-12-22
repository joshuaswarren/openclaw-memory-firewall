"""Formal policy-diff verification for the OpenShell boundary policy.

Parses the OpenShell policy YAML into a canonical grant set, diffs a candidate
against the operator boundary and cross-checks the openshell-prover (Z3)
answer and witness against that diff: a candidate inside the boundary must
have zero excess grants, and a candidate that widens past the boundary must
yield a witness that is a member of the structured excess set. Standard
library only, so it runs offline and from unit tests.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
DOMAINS = frozenset({'filesystem', 'network_l4', 'network_rest', 'process', 'landlock'})


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise RuntimeError(reason)


# --- minimal YAML subset (mappings, sequences, inline {…} and […]) ---

def _scalar(text: str):
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in '"\'':
        return text[1:-1]
    low = text.lower()
    if low == 'true':
        return True
    if low == 'false':
        return False
    if text.lstrip('-').isdigit():
        return int(text)
    return text


def _parts(text: str) -> list[str]:
    out, depth, start = [], 0, 0
    for index, char in enumerate(text):
        if char in '{[':
            depth += 1
        elif char in '}]':
            depth -= 1
        elif char == ',' and depth == 0:
            out.append(text[start:index].strip())
            start = index + 1
    tail = text[start:].strip()
    if tail:
        out.append(tail)
    return out


def _inline(text: str):
    text = text.strip()
    if text.startswith('{') and text.endswith('}'):
        pairs = {}
        for part in _parts(text[1:-1]):
            key, sep, value = part.partition(':')
            if not sep or not key.strip():
                raise ValueError(f'bad inline mapping: {text!r}')
            pairs[key.strip()] = _inline(value)
        return pairs
    if text.startswith('[') and text.endswith(']'):
        return [_inline(part) for part in _parts(text[1:-1])]
    return _scalar(text)


def _strip_comment(line: str) -> str:
    quote = None
    for index, char in enumerate(line):
        if quote:
            if char == quote:
                quote = None
        elif char in '"\'':
            quote = char
        elif char == '#' and (index == 0 or line[index - 1].isspace()):
            return line[:index].rstrip()
    return line.rstrip()


def _rows(text: str):
    rows = []
    for number, raw in enumerate(text.splitlines(), 1):
        cleaned = _strip_comment(raw)
        if not cleaned.strip():
            continue
        indented = cleaned[:len(cleaned) - len(cleaned.lstrip(' '))]
        if '\t' in indented:
            raise ValueError(f'line {number}: tabs are not supported')
        rows.append((len(indented), cleaned.strip(), number))
    return rows


def _mapping(rows, index, indent):
    result = {}
    while index < len(rows):
        level, content, number = rows[index]
        if level < indent:
            break
        if level > indent:
            raise ValueError(f'line {number}: unexpected indentation')
        if content.startswith('- '):
            break
        key, sep, value = content.partition(':')
        if not sep or not key.strip():
            raise ValueError(f'line {number}: expected key: value')
        key = key.strip()
        if key in result:
            raise ValueError(f'line {number}: duplicate key {key!r}')
        index += 1
        if value.strip():
            result[key] = _inline(value)
        elif index < len(rows) and rows[index][0] > indent:
            result[key], index = _block(rows, index, rows[index][0])
        else:
            result[key] = None
    return result, index


def _sequence(rows, index, indent):
    items = []
    while index < len(rows):
        level, content, number = rows[index]
        if level != indent or not content.startswith('- '):
            break
        rest = content[2:].strip()
        index += 1
        if ':' in rest and not rest.startswith(('{', '[')):
            key, _, value = rest.partition(':')
            item = {}
            if value.strip():
                item[key.strip()] = _inline(value)
            elif index < len(rows) and rows[index][0] > indent:
                item[key.strip()], index = _block(rows, index, rows[index][0])
            else:
                item[key.strip()] = None
            while index < len(rows) and rows[index][0] > indent and not rows[index][1].startswith('- '):
                extra, index = _mapping(rows, index, rows[index][0])
                item.update(extra)
            items.append(item)
        else:
            items.append(_inline(rest))
    return items, index


def _block(rows, index, indent):
    if rows[index][1].startswith('- '):
        return _sequence(rows, index, indent)
    return _mapping(rows, index, indent)


def parse_policy(text: str) -> dict:
    """Parse one of the shipped OpenShell policy YAML documents."""
    rows = _rows(text)
    if not rows:
        raise ValueError('empty policy document')
    value, index = _block(rows, 0, rows[0][0])
    if index != len(rows):
        raise ValueError(f'line {rows[index][2]}: trailing content')
    if not isinstance(value, dict):
        raise ValueError('policy document must be a mapping')
    return value


# --- canonical grant set and diff ---

# Permissiveness ranks: lower is stricter. A candidate with a higher rank than
# the boundary weakens enforcement and must be reported as an excess violation.
LANDLOCK_RANK = {'hard_requirement': 0, 'best_effort': 1, 'disabled': 2}
ENFORCEMENT_RANK = {'enforce': 0, 'audit': 1, 'none': 2}


def grants(policy: dict) -> set[tuple]:
    """Every positive capability the policy grants, in canonical order.

    Restriction levels (landlock.compatibility, endpoint.enforcement) are
    compared monotonically by permissiveness inside diff() rather than as flat
    set elements, so weakening or dropping a restriction always appears in
    `excess` instead of `headroom`.
    """
    out: set[tuple] = set()
    filesystem = policy.get('filesystem_policy') or {}
    unknown_fs = set(filesystem) - {'read_only', 'read_write'}
    if unknown_fs:
        raise ValueError(f'unsupported filesystem_policy fields: {sorted(unknown_fs)}')
    for key in ('read_only', 'read_write'):
        for path in filesystem.get(key) or []:
            out.add(('filesystem', key, str(path)))
    landlock = policy.get('landlock') or {}
    unknown_ll = set(landlock) - {'compatibility'}
    if unknown_ll:
        raise ValueError(f'unsupported landlock fields: {sorted(unknown_ll)}')
    for network in (policy.get('network_policies') or {}).values():
        unknown_net = set(network or {}) - {'name', 'endpoints'}
        if unknown_net:
            raise ValueError(f'unsupported network_policy fields: {sorted(unknown_net)}')
        for endpoint in (network or {}).get('endpoints') or []:
            unknown_ep = set(endpoint) - {'host', 'port', 'protocol', 'path', 'enforcement', 'rules'}
            if unknown_ep:
                raise ValueError(f'unsupported endpoint fields: {sorted(unknown_ep)}')
            host = str(endpoint.get('host'))
            port = int(endpoint.get('port'))
            protocol = str(endpoint.get('protocol'))
            out.add(('network_l4', host, port, protocol))
            if endpoint.get('path'):
                out.add(('network_rest', host, port, protocol, '', str(endpoint['path'])))
            for rule in endpoint.get('rules') or []:
                unknown_rule = set(rule) - {'allow'}
                if unknown_rule:
                    raise ValueError(f'unsupported rule fields: {sorted(unknown_rule)}')
                allow = rule.get('allow') or {}
                unknown_allow = set(allow) - {'method', 'path'}
                if unknown_allow:
                    raise ValueError(f'unsupported allow fields: {sorted(unknown_allow)}')
                out.add(('network_rest', host, port, protocol,
                         str(allow.get('method', '')), str(allow.get('path', ''))))
    known = {'version', 'filesystem_policy', 'landlock', 'network_policies'}
    for key in sorted(set(policy) - known):
        out.add(('setting', key, json.dumps(policy[key], sort_keys=True)))
    if policy.get('version') != 1:
        out.add(('setting', 'version', json.dumps(policy.get('version'))))
    return out


def _landlock_mode(policy: dict) -> str:
    landlock = policy.get('landlock') or {}
    raw = landlock.get('compatibility')
    if raw is None:
        return 'disabled'
    mode = str(raw)
    if mode not in LANDLOCK_RANK:
        raise ValueError(f'unknown landlock compatibility: {mode!r}')
    return mode


def _endpoint_enforcements(policy: dict) -> dict[tuple[str, int, str], str]:
    modes: dict[tuple[str, int, str], str] = {}
    for network in (policy.get('network_policies') or {}).values():
        for endpoint in (network or {}).get('endpoints') or []:
            key = (str(endpoint.get('host')), int(endpoint.get('port')), str(endpoint.get('protocol')))
            raw = endpoint.get('enforcement')
            mode = 'none' if raw is None else str(raw)
            if mode not in ENFORCEMENT_RANK:
                raise ValueError(f'unknown enforcement mode: {mode!r}')
            modes[key] = mode
    return modes


def diff(candidate: dict, boundary: dict) -> dict:
    """Grants or weaker restrictions the candidate adds beyond the boundary."""
    have, allow = grants(candidate), grants(boundary)
    excess = set(have - allow)
    headroom = set(allow - have)
    shared = len(have & allow)

    cand_ll, bound_ll = _landlock_mode(candidate), _landlock_mode(boundary)
    if LANDLOCK_RANK[cand_ll] > LANDLOCK_RANK[bound_ll]:
        excess.add(('landlock', 'compatibility', cand_ll))
    elif LANDLOCK_RANK[cand_ll] < LANDLOCK_RANK[bound_ll]:
        headroom.add(('landlock', 'compatibility', bound_ll))
    else:
        shared += 1

    cand_enf, bound_enf = _endpoint_enforcements(candidate), _endpoint_enforcements(boundary)
    for key, c_mode in cand_enf.items():
        b_mode = bound_enf.get(key)
        if b_mode is None:
            continue
        if ENFORCEMENT_RANK[c_mode] > ENFORCEMENT_RANK[b_mode]:
            excess.add(('enforcement', key[0], key[1], c_mode))
        elif ENFORCEMENT_RANK[c_mode] < ENFORCEMENT_RANK[b_mode]:
            headroom.add(('enforcement', key[0], key[1], b_mode))
        else:
            shared += 1

    return {
        'excess': [list(item) for item in sorted(excess)],
        'headroom': [list(item) for item in sorted(headroom)],
        'shared': shared,
    }


def witness_matches(grant, witness: dict) -> bool:
    """Whether a solver witness names one specific grant in the excess set.

    Covers filesystem, network (L4 + REST), and landlock domains explicitly;
    incomplete witnesses missing required identifying fields are rejected.
    """
    domain = witness.get('domain')
    if domain == 'network':
        host, port, protocol = witness.get('host'), witness.get('port'), witness.get('protocol')
        if not host or port is None or not protocol:
            return False
        method, path = witness.get('method'), witness.get('path')
        if grant[0] == 'network_l4':
            return (grant[1] == host and grant[2] == port and grant[3] == protocol
                    and not method and not path)
        if grant[0] == 'network_rest':
            if grant[4]:
                return (bool(method) and bool(path)
                        and grant[1] == host and grant[2] == port and grant[3] == protocol
                        and grant[4] == method and grant[5] == path)
            return (not method and bool(path)
                    and grant[1] == host and grant[2] == port and grant[3] == protocol
                    and grant[5] == path)
        return False
    if domain == 'filesystem':
        path = witness.get('path')
        return grant[0] == 'filesystem' and isinstance(path, str) and bool(path) and grant[2] == path
    if domain == 'landlock':
        candidate = witness.get('candidate')
        return grant[0] == 'landlock' and isinstance(candidate, str) and bool(candidate) and grant[2] == candidate
    return False


def judge(candidate_text: str, boundary_text: str, answer: dict, returncode: int | None = None) -> dict:
    """Check one prover answer against the structured diff it is supposed to certify."""
    delta = diff(parse_policy(candidate_text), parse_policy(boundary_text))
    result = answer.get('result')
    code = answer.get('exit_code')
    if returncode is not None:
        require(returncode == code, f'unexpected Z3 exit code ({returncode} != {code})')
    domains = set((answer.get('coverage') or {}).get('domains') or [])
    require(domains == DOMAINS, 'proof scope changed')
    witness = answer.get('counterexample')
    if result == 'within_boundary':
        require(code == 0 and witness is None and not delta['excess'], 'candidate not within boundary')
        witnessed = []
    elif result == 'exceeds_boundary':
        require(code == 1 and isinstance(witness, dict), 'missing counterexample')
        witnessed = [grant for grant in delta['excess'] if witness_matches(grant, witness)]
        require(bool(witnessed), 'counterexample is not an excess grant')
    else:
        raise RuntimeError(f'unknown prover result: {result}')
    return {
        'result': result,
        'exit_code': code,
        'domains': sorted(domains),
        'witness': witness,
        'excess': delta['excess'],
        'headroom': delta['headroom'],
        'witnessed': witnessed,
    }


def run_prover(prover, candidate, boundary, *, env=None, cwd=None, timeout=45):
    process = subprocess.run([str(prover), 'check', str(candidate), '--boundary', str(boundary), '-o', 'json'],
                             env=env, cwd=cwd, stdout=subprocess.PIPE, timeout=timeout)
    return process.returncode, json.loads(process.stdout)


def verify_candidate(prover, candidate, boundary, *, env=None, cwd=None) -> dict:
    candidate, boundary = Path(candidate), Path(boundary)
    returncode, answer = run_prover(prover, candidate, boundary, env=env, cwd=cwd)
    record = judge(candidate.read_text(), boundary.read_text(), answer, returncode)
    record.update(candidate=str(candidate), boundary=str(boundary))
    return record


def widened_control(policy_text: str) -> str:
    """Swap the approved path for /archive, the shipped negative control."""
    control = policy_text.replace('/summary', '/archive')
    require(control != policy_text, 'control did not change the policy')
    return control


def within_control(policy_text: str) -> str:
    """Add one rule the boundary already allows, leaving zero excess grants."""
    lines = policy_text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        if '- allow:' in line and '/summary' in line:
            indent = line[:len(line) - len(line.lstrip())]
            lines.insert(index + 1, f'{indent}- allow: {{ method: POST, path: /receipt }}\n')
            return ''.join(lines)
    raise RuntimeError('policy template changed')


def weakened_landlock_control(policy_text: str) -> str:
    """Weaken landlock compatibility from hard_requirement to best_effort."""
    control = policy_text.replace('hard_requirement', 'best_effort')
    require(control != policy_text, 'landlock control did not change the policy')
    return control


def verify(runtime, home, *, env=None, cwd=None) -> dict:
    """Certify five policy-diff cases: shipped, within, reverse, /archive control, and weakened landlock."""
    runtime, home = Path(runtime), Path(home)
    policy = ROOT / 'policy/vendor.yaml'
    boundary = ROOT / 'policy/boundary.yaml'
    prover = runtime / 'bin/openshell-prover'
    text = policy.read_text()

    within = home / 'within.yaml'
    within.write_text(within_control(text))
    control = home / 'control.yaml'
    control.write_text(widened_control(text))
    weak_ll = home / 'weak-landlock.yaml'
    weak_ll.write_text(weakened_landlock_control(text))

    records = {
        'shipped': verify_candidate(prover, policy, boundary, env=env, cwd=cwd),
        'within': verify_candidate(prover, within, boundary, env=env, cwd=cwd),
        'reverse': verify_candidate(prover, boundary, policy, env=env, cwd=cwd),
        'control': verify_candidate(prover, control, boundary, env=env, cwd=cwd),
        'weak_landlock': verify_candidate(prover, weak_ll, boundary, env=env, cwd=cwd),
    }
    for name in ('shipped', 'within'):
        require(records[name]['result'] == 'within_boundary' and not records[name]['excess'],
                f'{name}: expected within_boundary with zero excess')
    require(len(records['within']['headroom']) == len(records['shipped']['headroom']) - 1,
            'within control did not consume exactly one boundary grant')
    for name in ('reverse', 'control', 'weak_landlock'):
        require(records[name]['result'] == 'exceeds_boundary' and records[name]['witnessed'],
                f'{name}: expected exceeds_boundary with a witnessed excess grant')
    require(records['control']['witness'].get('path') == '/archive',
            'control did not yield the expected /archive witness')
    require(records['weak_landlock']['witness'].get('domain') == 'landlock'
            and records['weak_landlock']['witness'].get('candidate') == 'best_effort',
            'weak_landlock control did not yield the expected landlock witness')
    return records


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate')
    parser.add_argument('--boundary', default=str(ROOT / 'policy/boundary.yaml'))
    parser.add_argument('--prover', help='openshell-prover binary; omit for the structural diff only')
    args = parser.parse_args(argv)
    if args.prover:
        print(json.dumps(verify_candidate(args.prover, args.candidate, args.boundary), indent=2))
    else:
        delta = diff(parse_policy(Path(args.candidate).read_text()),
                     parse_policy(Path(args.boundary).read_text()))
        print(json.dumps(delta, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
