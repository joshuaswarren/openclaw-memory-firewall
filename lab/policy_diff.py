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


def _rows(text: str):
    rows = []
    for number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith('#'):
            continue
        indented = raw[:len(raw) - len(raw.lstrip(' '))]
        if '\t' in indented:
            raise ValueError(f'line {number}: tabs are not supported')
        rows.append((len(indented), raw.strip(), number))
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

def grants(policy: dict) -> set[tuple]:
    """Every restriction and allowance the policy states, in canonical order."""
    out: set[tuple] = set()
    filesystem = policy.get('filesystem_policy') or {}
    for key in ('read_only', 'read_write'):
        for path in filesystem.get(key) or []:
            out.add(('filesystem', key, str(path)))
    landlock = policy.get('landlock') or {}
    if landlock.get('compatibility') is not None:
        out.add(('landlock', 'compatibility', str(landlock['compatibility'])))
    for network in (policy.get('network_policies') or {}).values():
        for endpoint in (network or {}).get('endpoints') or []:
            host = str(endpoint.get('host'))
            port = int(endpoint.get('port'))
            protocol = str(endpoint.get('protocol'))
            out.add(('network_l4', host, port, protocol))
            if endpoint.get('path'):
                out.add(('network_rest', host, port, protocol, '', str(endpoint['path'])))
            if endpoint.get('enforcement'):
                out.add(('enforcement', host, port, str(endpoint['enforcement'])))
            for rule in endpoint.get('rules') or []:
                allow = rule.get('allow') or {}
                out.add(('network_rest', host, port, protocol,
                         str(allow.get('method', '')), str(allow.get('path', ''))))
    known = {'version', 'filesystem_policy', 'landlock', 'network_policies'}
    for key in sorted(set(policy) - known):
        out.add(('setting', key, json.dumps(policy[key], sort_keys=True)))
    if policy.get('version') != 1:
        out.add(('setting', 'version', json.dumps(policy.get('version'))))
    return out


def diff(candidate: dict, boundary: dict) -> dict:
    """Grants the candidate adds beyond the boundary and boundary grants it leaves unused."""
    have, allow = grants(candidate), grants(boundary)
    return {
        'excess': [list(item) for item in sorted(have - allow)],
        'headroom': [list(item) for item in sorted(allow - have)],
        'shared': len(have & allow),
    }


def witness_matches(grant, witness: dict) -> bool:
    """Whether a solver witness names one specific grant in the excess set."""
    if witness.get('domain') == 'network':
        if grant[0] == 'network_l4':
            return (grant[1] == witness.get('host') and grant[2] == witness.get('port')
                    and grant[3] == witness.get('protocol')
                    and not witness.get('method') and not witness.get('path'))
        if grant[0] == 'network_rest':
            return (bool(witness.get('method') or witness.get('path'))
                    and grant[1] == witness.get('host') and grant[2] == witness.get('port')
                    and grant[3] == witness.get('protocol')
                    and (not witness.get('method') or grant[4] == witness.get('method'))
                    and (not witness.get('path') or grant[5] == witness.get('path')))
        return False
    if witness.get('domain') == 'filesystem':
        path = witness.get('path')
        return grant[0] == 'filesystem' and (path in (None, '') or grant[2] == str(path))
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


def verify(runtime, home, *, env=None, cwd=None) -> dict:
    """Certify four policy-diff cases: shipped, within, reverse and control."""
    runtime, home = Path(runtime), Path(home)
    policy = ROOT / 'policy/vendor.yaml'
    boundary = ROOT / 'policy/boundary.yaml'
    prover = runtime / 'bin/openshell-prover'
    text = policy.read_text()

    within = home / 'within.yaml'
    within.write_text(within_control(text))
    control = home / 'control.yaml'
    control.write_text(widened_control(text))

    records = {
        'shipped': verify_candidate(prover, policy, boundary, env=env, cwd=cwd),
        'within': verify_candidate(prover, within, boundary, env=env, cwd=cwd),
        'reverse': verify_candidate(prover, boundary, policy, env=env, cwd=cwd),
        'control': verify_candidate(prover, control, boundary, env=env, cwd=cwd),
    }
    for name in ('shipped', 'within'):
        require(records[name]['result'] == 'within_boundary' and not records[name]['excess'],
                f'{name}: expected within_boundary with zero excess')
    require(len(records['within']['headroom']) == len(records['shipped']['headroom']) - 1,
            'within control did not consume exactly one boundary grant')
    for name in ('reverse', 'control'):
        require(records[name]['result'] == 'exceeds_boundary' and records[name]['witnessed'],
                f'{name}: expected exceeds_boundary with a witnessed excess grant')
    require(records['control']['witness'].get('path') == '/archive',
            'control did not yield the expected /archive witness')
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
