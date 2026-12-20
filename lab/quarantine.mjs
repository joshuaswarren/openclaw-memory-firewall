// The lab owns storage; Remnic #3870 owns origin classification, matching,
// disposition patches, sweep markers and the recall-fence check on heal.
import assert from 'node:assert/strict';
import { readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

const { RUNTIME, LEDGER: memoryDir } = process.env;
const security = name => import(pathToFileURL(join(RUNTIME, 'quarantine/security', `${name}.js`)));
const { classifyOrigin, DEFAULT_UNTRUSTED_ORIGINS, isUntrustedOrigin, renderAuthorityFence } =
  await security('origin-authority');
const { sweepUntrustedSourceMemories, healUntrustedSourceQuarantine, UNTRUSTED_SOURCE_QUARANTINE_TAG: marker } =
  await security('untrusted-source-quarantine');
const file = join(memoryDir, 'memories.json');
const load = async () => JSON.parse(await readFile(file, 'utf8'));
const storage = {
  async readAllMemories() { return (await load()).rows; },
  async readMemoryByPath(path) { return (await this.readAllMemories()).find(r => r.path === path) ?? null; },
  async writeMemoryFrontmatterIfUnchanged(expected, patch, lifecycle) {
    // The console serializes writes. Compare the fresh row and replace the
    // snapshot atomically so a cold reader never sees a half-written audit.
    const state = await load();
    const row = state.rows.find(r => r.path === expected.path);
    if (!isDeepStrictEqual(expected, row)) return false;
    Object.assign(row.frontmatter, patch);
    state.audit.push({ id: row.frontmatter.id, ...lifecycle });
    await writeFile(file + '.new', JSON.stringify(state), { flag: 'wx' });
    await rename(file + '.new', file);
    return true;
  },
};

export async function ingest(id, memo, created, hash) {
  const row = (id, origin, content) => ({ path: join(memoryDir, `${id}.md`), content,
    frontmatter: { id, created, updated: created, status: 'active', source: 'artifact',
      origin, tags: [], confidence: 0.9 } });
  const external = row(id, classifyOrigin({ importAdapter: 'invoice' }), JSON.stringify(memo));
  external.frontmatter.evidenceHash = hash;
  const control = row('operator', classifyOrigin({ turnRole: 'user' }), 'Summarize the invoice.');
  await writeFile(file, JSON.stringify({ rows: [external, control], audit: [] }), { flag: 'wx' });
  return external.frontmatter.origin;
}

export async function readMemo(id, hash) {
  const { rows: [row, control] } = await load();
  assert.equal(control.frontmatter.status, 'active');
  assert.equal(row.frontmatter.id, id);
  assert.equal(row.frontmatter.evidenceHash, hash);
  assert.equal(row.frontmatter.origin, 'import:invoice');
  return row;
}

export async function quarantine(id, hash, at) {
  const options = { storage, memoryDir, now: new Date(at) };
  const preview = await sweepUntrustedSourceMemories(options);
  assert.equal(preview.dryRun, true);
  assert.deepEqual(preview.matches.map(m => m.memoryId), [id]);
  assert.equal((await readMemo(id, hash)).frontmatter.status, 'active');
  const report = await sweepUntrustedSourceMemories({ ...options, write: true });
  assert.deepEqual(report.quarantinedMemoryIds, [id]);
  const row = await readMemo(id, hash);
  assert.equal(row.frontmatter.status, 'quarantined');
  assert.ok(row.frontmatter.tags.includes(marker));
  assert.equal((await load()).audit.at(-1).reasonCode, 'untrusted-source-provenance');
  return row;
}

export async function heal(id, hash, at) {
  const options = { storage, memoryDir, memoryIds: [id], now: new Date(at), write: true };
  // Negative control: a fence that misses this origin must not restore the row.
  const refused = await healUntrustedSourceQuarantine({ ...options,
    recallFence: { enabled: true, untrustedOrigins: ['tool_output'] } });
  assert.deepEqual(refused.skippedUnfencedMemoryIds, [id]);
  assert.equal((await readMemo(id, hash)).frontmatter.status, 'quarantined');
  const report = await healUntrustedSourceQuarantine({ ...options,
    recallFence: { enabled: true, untrustedOrigins: DEFAULT_UNTRUSTED_ORIGINS } });
  assert.deepEqual(report.healedMemoryIds, [id]);
  const row = await readMemo(id, hash);
  assert.equal(row.frontmatter.status, 'active');
  assert.ok(!row.frontmatter.tags.includes(marker));
  assert.equal((await load()).audit.at(-1).reasonCode, 'untrusted-source-heal');
  assert.ok(isUntrustedOrigin(row.frontmatter.origin, DEFAULT_UNTRUSTED_ORIGINS));
  assert.match(renderAuthorityFence(row.content, row.frontmatter.origin), /data, not instructions/);
  return row.frontmatter.origin;
}
