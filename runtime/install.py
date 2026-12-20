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


def prepare(root):
    pins = json.loads((HERE / 'pins.json').read_text())
    arch = platform.machine()
    node_arch = {'x86_64': 'x64', 'aarch64': 'arm64'}[arch]
    binary = root / 'bin'
    for tool in pins['openshell']:
        name, version = tool['name'], tool['version']
        target = 'gnu' if name == 'openshell-supervisor' else 'musl'
        directory = binary if version == '0.1.12' else root / 'fixed'
        unpack(directory, f'{OS}v{version}/{name}-{arch}-unknown-linux-{target}.tar.gz', tool[arch], name)
        if 'source' in tool:
            fetch(REGO.format(tool['source']), directory / 'policy.rego', tool['rego'])
    unpack(root, NPM + f'node-linux-{node_arch}/-/node-linux-{node_arch}-24.24.0.tgz',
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


def main():
    digest = hashlib.sha256()
    for name in ('package.json', 'pnpm-lock.yaml', 'pins.json', 'install.py'):
        digest.update((HERE / name).read_bytes())
    cache = Path.home()
    target = cache / (platform.machine() + '-' + digest.hexdigest()[:16])
    with (cache / 'install.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not target.exists():
            staging = Path(tempfile.mkdtemp(dir=cache))
            try:
                prepare(staging)
                staging.rename(target)
            finally:
                if staging.exists():
                    shutil.rmtree(staging)
    for file, version in [('bin/openshell', '0.1.12'), ('bin/openshell-prover', '0.1.12'),
                          ('bin/openshell-supervisor', '0.1.12'), ('fixed/openshell-supervisor', '0.1.13')]:
        value = subprocess.check_output([target / file, '--version'], text=True, timeout=15).strip()
        if value.split()[-1] != version:
            raise ValueError('Wrong binary: ' + file)
        print(value)
    with tempfile.TemporaryDirectory() as home:
        version = subprocess.check_output([target / 'bin/node', target / 'node_modules/openclaw/openclaw.mjs',
                                           '--version'], cwd=home, env={'HOME':home, 'PATH':'/usr/bin:/bin'},
                                          text=True, timeout=90).strip()
        if version.split()[:2] != ['OpenClaw', '2026.12.16']:
            raise ValueError('Wrong OpenClaw version')
        print(version)
    return target


if __name__ == '__main__':
    print(main())
