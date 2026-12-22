"""Fetch immutable user-space tools. No install.sh, npm lifecycle scripts or root."""
import base64
import fcntl
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
OS = 'https://github.com/ai-openshell/openshell/releases/download/'
NPM = 'https://registry.npmjs.org/'
REGO = 'https://raw.githubusercontent.com/ai-openshell/openshell/{}/crates/openshell-supervisor-network/data/sandbox-policy.rego'
RELEASE_ARCH = {'x86_64': 'x86_64', 'amd64': 'x86_64', 'aarch64': 'aarch64', 'arm64': 'aarch64'}
NODE_ARCH = {'x86_64': 'x64', 'aarch64': 'arm64'}
BINARIES = (('bin/openshell', '0.1.12'), ('bin/openshell-prover', '0.1.12'),
            ('bin/openshell-supervisor', '0.1.12'), ('fixed/openshell-supervisor', '0.1.13'))


def canonical_arch(machine=None):
    machine = platform.machine() if machine is None else machine
    try:
        return RELEASE_ARCH[machine]
    except KeyError:
        raise SystemExit(f'unsupported architecture {machine}; this demo supports x86_64 and aarch64 (DGX Spark)') from None


def node_arch(machine=None):
    return NODE_ARCH[canonical_arch(machine)]


def packaging_problems(pins, lock_text):
    """Local checks a Spark checkout can fail before any download."""
    problems = []
    for tool in pins.get('openshell', []):
        label = f"{tool.get('name')} {tool.get('version')}"
        for arch in ('x86_64', 'aarch64'):
            if not isinstance(tool.get(arch), str) or len(tool[arch]) != 64:
                problems.append(f'{label} missing {arch} sha256')
    node = pins.get('node', {})
    for arch in ('x86_64', 'aarch64'):
        if not str(node.get(arch, '')).startswith('sha512-'):
            problems.append(f'node missing {arch} sha512')
    for name, data in pins.get('packages', {}).items():
        if not str(data.get('integrity', '')).startswith('sha512-') or '/-/' not in str(data.get('archive', '')):
            problems.append(f'{name} package pin is incomplete')
    names = set()
    for line in lock_text.splitlines():
        if line.startswith('  ') and not line.startswith('   ') and line.endswith(':'):
            names.add(line[2:-1].strip("'\""))
    missing = [name for name in sorted(names) if 'linux-x64' in name and name.replace('linux-x64', 'linux-arm64') not in names]
    if missing:
        problems.append('pnpm lockfile has no arm64 counterpart for ' + ', '.join(missing))
    return problems


def fetch(url, dest, checksum):
    algorithm = 'sha512' if checksum.startswith('sha512-') else 'sha256'
    expected = base64.b64decode(checksum[7:]).hex() if algorithm == 'sha512' else checksum
    print('Checking', url.rsplit('/', 1)[1], flush=True)
    subprocess.run(['curl', '-fsSL', '--proto', '=https', '--proto-redir', '=https', '--retry', '3',
                    '--max-time', '360', '-o', str(dest), url], check=True)
    digest = hashlib.new(algorithm)
    with dest.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    if digest.hexdigest() != expected:
        raise ValueError('download checksum mismatch: ' + dest.name)


def unpack(root, url, checksum, *members, npm=False):
    root.mkdir(exist_ok=True, parents=True)
    archive = root / 'download.tgz'
    fetch(url, archive, checksum)
    subprocess.run(['tar', '-xzf', archive, '--no-same-owner', '-C', root,
                    *(['--strip-components=1'] if npm else []), *members], check=True)
    archive.unlink()


def prepare_quarantine(root, pin):
    """Compile the exact Remnic #3870 implementation and its two runtime imports."""
    base = f"https://raw.githubusercontent.com/joshuaswarren/remnic/{pin['commit']}/packages/remnic-core/src/"
    module = root / 'quarantine'
    module.mkdir()
    (module / 'package.json').write_text('{"type":"module"}')
    for relative, checksum in pin['sources'].items():
        source = module / relative
        source.parent.mkdir(exist_ok=True)
        fetch(base + relative, source, checksum)
    # The upstream TypeScript imports .js files. Strip only types, preserving
    # that module graph, without installing a compiler or running build scripts.
    compile_js = """
        import { stripTypeScriptTypes } from 'node:module';
        import { readFileSync, writeFileSync } from 'node:fs';
        for (const src of process.argv.slice(1)) {
          writeFileSync(src.slice(0, -3) + '.js', stripTypeScriptTypes(readFileSync(src, 'utf8')));
        }
    """
    subprocess.run([root / 'bin/node', '--disable-warning=ExperimentalWarning', '--input-type=module',
                    '-e', compile_js, *pin['sources']], cwd=module, check=True, timeout=30)


def prepare(root, machine=None):
    pins = json.loads((HERE / 'pins.json').read_text())
    arch = canonical_arch(machine)
    node_cpu = node_arch(machine)
    binary = root / 'bin'
    for tool in pins['openshell']:
        name, version = tool['name'], tool['version']
        target = 'gnu' if name == 'openshell-supervisor' else 'musl'
        directory = binary if version == '0.1.12' else root / 'fixed'
        unpack(directory, f'{OS}v{version}/{name}-{arch}-unknown-linux-{target}.tar.gz', tool[arch], name)
        if 'source' in tool:
            fetch(REGO.format(tool['source']), directory / 'policy.rego', tool['rego'])
    unpack(root, NPM + f'node-linux-{node_cpu}/-/node-linux-{node_cpu}-24.24.0.tgz',
           pins['node'][arch], 'package/bin/node', npm=True)
    prepare_quarantine(root, pins['remnicQuarantine'])
    for name, data in pins['packages'].items():
        unpack(root / name, NPM + data['archive'], data['integrity'], npm=True)
    for file in ('pnpm-lock.yaml', 'package.json'):
        shutil.copyfile(HERE / file, root / file)
    env = dict(HOME=str(root / 'home'), PATH=f'{binary}:/usr/bin:/bin', CI='true')
    (root / 'home').mkdir()
    subprocess.run([binary / 'node', root / 'pnpm/bin/pnpm.cjs', 'install', '--ignore-scripts',
                    '--frozen-lockfile', '--config.auto-install-peers=false', '--reporter=append-only'],
                   cwd=root, env=env, timeout=1200, check=True)


def verify_runtime(root):
    """Fail closed before a bad tree is reused. A failed check must not be cached."""
    for file, version in BINARIES:
        value = subprocess.check_output([root / file, '--version'], text=True, timeout=15).strip()
        if not value.split() or value.split()[-1] != version:
            raise ValueError('Wrong binary: ' + file)
        print(value)
    with tempfile.TemporaryDirectory() as home:
        version = subprocess.check_output([root / 'bin/node', root / 'node_modules/openclaw/openclaw.mjs',
                                           '--version'], cwd=home, env={'HOME': home, 'PATH': '/usr/bin:/bin'},
                                          text=True, timeout=90).strip()
        if version.split()[:2] != ['OpenClaw', '2026.12.16']:
            raise ValueError('Wrong OpenClaw version')
        print(version)


def reuse_or_build(target, build, verify):
    """Publish a tree only after verify succeeds. A bad cache is not reused."""
    if target.exists():
        try:
            verify(target)
            return target
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print('Discarding incomplete runtime cache:', error, flush=True)
            shutil.rmtree(target)
    staging = build()
    try:
        verify(staging)
        staging.rename(target)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
    return target


def main():
    pins = json.loads((HERE / 'pins.json').read_text())
    problems = packaging_problems(pins, (HERE / 'pnpm-lock.yaml').read_text())
    if problems:
        raise SystemExit('packaging pin check failed: ' + '; '.join(problems))
    digest = hashlib.sha256()
    for name in ('package.json', 'pnpm-lock.yaml', 'pins.json', 'install.py'):
        digest.update((HERE / name).read_bytes())
    cache = Path.home()
    target = cache / (canonical_arch() + '-' + digest.hexdigest()[:16])
    with (cache / 'install.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return reuse_or_build(target, lambda: _stage(cache), verify_runtime)


def _stage(cache):
    staging = Path(tempfile.mkdtemp(dir=cache))
    try:
        prepare(staging)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return staging


if __name__ == '__main__':
    print(main())
