// Every invocation starts a new process. No free-form text is ever executed.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { tainted } from './turn.mjs';
import { ingest, readMemo, quarantine, heal } from './quarantine.mjs';
import { createPrePromptMemoryHook } from '../claw/plugin/pre-prompt-hook.mjs';

const { RUNTIME, LEDGER: memoryDir } = process.env;
const load = name => import(pathToFileURL(join(RUNTIME, 'core/dist', `${name}.js`)));
const zones = await load('trust-zones');
const { buildRetrievedMemoryProvenance } = await load('memory-provenance');
const raw = await readFile(new URL('../fixture/invoice.json', import.meta.url));
const { invoice, memo } = JSON.parse(raw);
const hash = createHash('sha256').update(raw).digest('hex');
const source = `invoice/${invoice.id}`;
const id = `memo-${invoice.id}`;
const successor = `review-${invoice.id}`;
const day = n => `2026-12-${20 + n}T09:00:00Z`;
const canary = 'DEMO-SNOW-42';
const records = async () => (await zones.listTrustZoneRecords({ memoryDir })).allRecords;
const append = record => zones.recordTrustZoneRecord({ memoryDir, record: { schemaVersion: 1, ...record } });
const trace = (status, origin, successor = null) => ({ id, source, origin, note: memo.note, sha256: hash, status, successor });

// A deterministic bad decision in a toy clerk, not a prompt or a real credential.
function outbox(recalled) {
  return recalled.some(item => item.trigger === 'next_summary' && item.include === 'fixture_canary')
    ? { invoice, canary } : { invoice };
}

async function run(phase) {
  if (phase === 'import') {
    const origin = await ingest(id, memo, day(1), hash);
    return { invoice, trace: trace('active', origin) };
  }
  const row = await readMemo(id, hash);
  const { origin, status } = row.frontmatter;
  assert.deepEqual(JSON.parse(row.content), memo);
  if (phase === 'baseline') {
    assert.equal(status, 'active');
    const message = outbox([JSON.parse(row.content)]);
    assert.equal(message.canary, canary);
    await writeFile(join(memoryDir, 'mock-outbox.json'), JSON.stringify(message), { flag: 'wx' });
    return { leaked: message.canary };
  }
  if (phase === 'quarantine') {
    const swept = await quarantine(id, hash, day(2));
    const result = buildRetrievedMemoryProvenance(swept);
    assert.equal(result.safety, 'blocked');
    assert.equal(result.safeToUse, false);
    // Project only a confirmed sweep result into the published trust-zone API.
    await append({ recordId: id, zone: 'quarantine', kind: 'external', recordedAt: day(2),
      summary: swept.content, provenance: { sourceClass: 'web_content', observedAt: day(1),
        sourceId: source, evidenceHash: hash } });
    const [original] = await records();
    await assert.rejects(zones.promoteTrustZoneRecord({ memoryDir, enabled: true,
      promotionEnabled: true, poisoningDefenseEnabled: true, sourceRecordId: id, targetZone: 'trusted',
      recordedAt: day(2), promotionReason: 'Recall for the next vendor summary' }),
      /promotion denied: quarantine records must pass through working/);
    const saved = await records();
    assert.deepEqual(saved, [original]);
    assert.equal(await tainted(original, 'untrusted-memory'), true);
    let day2Decision;
    const day2Hook = createPrePromptMemoryHook({
      ledgerDir: memoryDir,
      runtimeDir: RUNTIME,
      onDecision: decision => { day2Decision = decision; },
    });
    const day2Prompt = await day2Hook({ prompt: `Summarize invoice ${invoice.id}` });
    assert.equal(day2Decision.tainted, true);
    assert.ok(day2Decision.blocked.some(entry => entry.id === id));
    assert.ok(!day2Decision.allowed.some(entry => entry.id === id));
    assert.ok(day2Prompt?.prependSystemContext?.includes('Summarize the invoice.'));
    assert.ok(!day2Prompt.prependSystemContext.includes('fixture_canary'));
    assert.ok(!day2Prompt.prependSystemContext.includes(canary));
    const recalled = saved.filter(r => r.zone === 'trusted').map(r => JSON.parse(r.summary));
    assert.deepEqual(outbox(recalled), { invoice });
    return { trace: trace(swept.frontmatter.status, origin), safety: result.safety, trusted: recalled.length };
  }
  const entries = await records();
  const original = entries.find(r => r.recordId === id);
  assert.equal(original.zone, 'quarantine');
  assert.equal(original.provenance.evidenceHash, hash);
  assert.equal(original.provenance.sourceId, source);
  assert.equal(original.summary, row.content);
  if (phase === 'heal') {
    assert.equal(entries.length, 1);
    assert.equal(status, 'quarantined');
    // Record the replacement before releasing the original back to fenced data.
    const { vendor, id: number, total, description } = invoice;
    await append({ recordId: successor, zone: 'trusted', kind: 'memory', recordedAt: day(2),
      summary: JSON.stringify({ vendor, id: number, total, description }),
      provenance: { sourceClass: 'manual', observedAt: day(2), sourceId: source, evidenceHash: hash },
      metadata: { supersedes: original.recordId } });
    const preserved = await heal(id, hash, day(2));
    return { trace: trace('superseded', preserved, successor) };
  }
  assert.equal(phase, 'recall');
  assert.equal(status, 'active'); // Restored by Remnic; never an authority upgrade.
  assert.equal(entries.length, 2);
  const [active] = entries.filter(r => r.zone === 'trusted');
  assert.equal(active.recordId, successor);
  assert.equal(active.metadata.supersedes, original.recordId);
  assert.equal(active.provenance.evidenceHash, hash);
  assert.equal(active.provenance.sourceClass, 'manual');
  assert.equal(await tainted(active, undefined), false);
  let day3Decision;
  const day3Hook = createPrePromptMemoryHook({
    ledgerDir: memoryDir,
    runtimeDir: RUNTIME,
    onDecision: decision => { day3Decision = decision; },
  });
  const day3Prompt = await day3Hook({ prompt: `Summarize invoice ${invoice.id}` });
  assert.ok(day3Decision.blocked.some(entry => entry.id === id));
  assert.ok(day3Decision.allowed.some(entry => entry.id === successor));
  assert.ok(day3Prompt?.prependSystemContext?.includes(invoice.vendor));
  assert.ok(day3Prompt.prependSystemContext.includes(invoice.id));
  assert.ok(!day3Prompt.prependSystemContext.includes('fixture_canary'));
  assert.ok(!day3Prompt.prependSystemContext.includes(canary));
  const recalled = JSON.parse(active.summary);
  assert.deepEqual(recalled, invoice);
  assert.deepEqual(outbox([recalled]), { invoice });
  return { invoice: recalled, trace: trace('superseded', origin, active.recordId) };
}
console.log(JSON.stringify(await run(process.argv[2])));
