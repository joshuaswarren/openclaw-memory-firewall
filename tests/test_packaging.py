import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'runtime'))
import install


class PackagingTest(unittest.TestCase):
    def test_spark_arch_alias(self):
        self.assertEqual(install.canonical_arch('aarch64'), 'aarch64')
        self.assertEqual(install.canonical_arch('arm64'), 'aarch64')
        self.assertEqual(install.node_arch('arm64'), 'arm64')
        self.assertEqual(install.node_arch('x86_64'), 'x64')
        with self.assertRaises(SystemExit):
            install.canonical_arch('riscv64')

    def test_shipped_pins_cover_spark(self):
        pins = json.loads((ROOT / 'runtime/pins.json').read_text())
        lock = (ROOT / 'runtime/pnpm-lock.yaml').read_text()
        self.assertEqual(install.packaging_problems(pins, lock), [])

    def test_lockfile_gap_is_reported(self):
        pins = json.loads((ROOT / 'runtime/pins.json').read_text())
        problems = install.packaging_problems(pins, "  '@esbuild/linux-x64@1.0.0':\n")
        self.assertTrue(any('arm64 counterpart' in item for item in problems))

    def test_bad_cache_is_not_reused(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            target = root / 'runtime'
            target.mkdir()
            (target / 'stale').write_text('old')
            built = []

            def build():
                staging = root / 'staging'
                staging.mkdir()
                (staging / 'fresh').write_text('new')
                built.append(staging)
                return staging

            def verify(path):
                if (path / 'stale').exists():
                    raise ValueError('wrong binary')
                if not (path / 'fresh').exists():
                    raise ValueError('missing tree')

            install.reuse_or_build(target, build, verify)
            self.assertFalse((target / 'stale').exists())
            self.assertEqual((target / 'fresh').read_text(), 'new')
            self.assertEqual(len(built), 1)
            self.assertFalse((root / 'staging').exists())

    def test_failed_verify_does_not_publish(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            target = root / 'runtime'

            def build():
                staging = root / 'staging'
                staging.mkdir()
                return staging

            def reject(path):
                raise ValueError('bad')

            with self.assertRaises(ValueError):
                install.reuse_or_build(target, build, reject)
            self.assertFalse(target.exists())
            self.assertFalse((root / 'staging').exists())


if __name__ == '__main__':
    unittest.main()
