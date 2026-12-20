// Run from a disposable HOME in a network namespace. The result file avoids
// mixing CLI diagnostics with the single machine-readable response.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const { HOME, PATH, OPENCLAW_ROOT: root } = process.env;
const { name, version } = JSON.parse(readFileSync(join(root, 'package.json')));
assert.equal(name, 'openclaw');
assert.equal(version, '2026.12.16');
const pluginId = 'claw-vendor-summary';
const directory = join(HOME, '.openclaw');
const output = join(HOME, 'result.json');
const plugins = {
  enabled: true, allow: [pluginId], entries: { [pluginId]: { enabled: true } },
  load: { paths: [fileURLToPath(new URL('./plugin', import.meta.url))] },
};
mkdirSync(directory, { mode: 0o700 });
writeFileSync(join(directory, 'openclaw.json'), JSON.stringify({ plugins }), { flag: 'wx' });
const run = spawnSync(process.execPath, [join(root, 'openclaw.mjs'), 'vendor-summary'], {
  input: readFileSync(0), timeout: 300_000, killSignal: 'SIGKILL',
  env: { HOME, PATH, LANG: 'C.UTF-8', NO_COLOR: '1', CLAW_SUMMARY_OUTPUT: output,
    OPENCLAW_OFFLINE: '1', OPENCLAW_NO_AUTO_UPDATE: '1', OPENCLAW_TELEMETRY: '0',
    OPENCLAW_DISABLE_BONJOUR: '1', OPENCLAW_DISABLE_BUNDLED_PLUGINS: '1' },
});
if (run.error) throw run.error;
assert.equal(run.status, 0, 'OpenClaw vendor-summary command failed');
const result = JSON.parse(readFileSync(output));
assert.equal(result.pluginId, pluginId);
assert.equal(result.command, 'vendor-summary');
assert.equal(result.tool, 'vendor_summary');
console.log(JSON.stringify({ summary: result.summary, version }));
