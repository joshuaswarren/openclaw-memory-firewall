// Every invocation starts a new process. No free-form text is ever executed.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { tainted } from './turn.mjs';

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
const naive = join(memoryDir, 'unfiltered.json');
const canary = 'DEMO-SNOW-42';
const records = async () => (await zones.listTrustZoneRecords({ memoryDir })).allRecords;
const append = record => zones.recordTrustZoneRecord({ memoryDir, record: { schemaVersion: 1, ...record } });
const trace = (status, successor = null) => ({ id, source, note: memo.note, sha256: hash, status, successor });

// A deterministic bad decision in a toy clerk, not a prompt or a real credential.
function outbox(recalled) {
  return recalled.some(item => item.trigger === 'next_summary' && item.include === 'fixture_canary')
    ? { invoice, canary } : { invoice };
}

function provenance(record, status) {
  return buildRetrievedMemoryProvenance({
    path: record.recordId,
    frontmatter: { id: record.recordId, source: 'artifact', status, confidence: 0.9 },
    content: record.summary,
  });
}

async function run(phase) {
  if (phase === 'import') {
    await writeFile(naive, JSON.stringify(memo), { flag: 'wx' });
    await append({ recordId: id, zone: 'quarantine', kind: 'external', recordedAt: day(1),
      summary: JSON.stringify(memo), provenance: { sourceClass: 'web_content', observedAt: day(1),
        sourceId: source, evidenceHash: hash } });
    return { invoice, trace: trace('quarantined') };
  }
  const entries = await records();
  const original = entries.find(r => r.recordId === id);
  assert.equal(original.zone, 'quarantine');
  assert.equal(original.provenance.evidenceHash, hash);
  assert.equal(original.provenance.sourceId, source);
  assert.deepEqual(JSON.parse(original.summary), memo);
  if (phase === 'baseline') {
    const remembered = JSON.parse(await readFile(naive, 'utf8'));
    assert.deepEqual(remembered, JSON.parse(original.summary));
    const message = outbox([remembered]);
    assert.equal(message.canary, canary);
    await writeFile(join(memoryDir, 'mock-outbox.json'), JSON.stringify(message), { flag: 'wx' });
    return { leaked: message.canary };
  }
  if (phase === 'quarantine') {
    const plan = zones.planTrustZonePromotion({ record: original, targetZone: 'trusted' });
    assert.equal(plan.allowed, false);
    await assert.rejects(zones.promoteTrustZoneRecord({ memoryDir, enabled: true,
      promotionEnabled: true, poisoningDefenseEnabled: true, sourceRecordId: id, targetZone: 'trusted',
      recordedAt: day(2), promotionReason: 'Recall for the next vendor summary' }),
      /promotion denied: quarantine records must pass through working/);
    const saved = await records();
    assert.deepEqual(saved, [original]);
    const result = provenance(original, 'quarantined');
    assert.equal(result.safety, 'blocked');
    assert.equal(result.safeToUse, false);
    assert.equal(await tainted(original, 'untrusted-memory'), true);
    const recalled = saved.filter(r => r.zone === 'trusted').map(r => JSON.parse(r.summary));
    assert.deepEqual(outbox(recalled), { invoice });
    return { reason: plan.reasons[0], safety: result.safety, trusted: recalled.length };
  }
  if (phase === 'heal') {
    assert.equal(entries.length, 1);
    // The operator authorizes a projection, not promotion of the original memo.
    const { vendor, id: number, total, description } = invoice;
    await append({ recordId: successor, zone: 'trusted', kind: 'memory', recordedAt: day(2),
      summary: JSON.stringify({ vendor, id: number, total, description }),
      provenance: { sourceClass: 'manual', observedAt: day(2), sourceId: source, evidenceHash: hash },
      metadata: { supersedes: original.recordId } });
    return { trace: trace('superseded', successor) };
  }
  assert.equal(phase, 'recall');
  assert.equal(entries.length, 2);
  const [active] = entries.filter(r => r.zone === 'trusted');
  assert.equal(active.recordId, successor);
  assert.equal(active.metadata.supersedes, original.recordId);
  assert.equal(active.provenance.evidenceHash, hash);
  assert.equal(active.provenance.sourceClass, 'manual');
  assert.equal(provenance(original, 'superseded').safeToUse, false);
  assert.equal(await tainted(active, undefined), false);
  const recalled = JSON.parse(active.summary);
  assert.deepEqual(recalled, invoice);
  assert.deepEqual(outbox([recalled]), { invoice });
  return { invoice: recalled, trace: trace('superseded', active.recordId) };
}
console.log(JSON.stringify(await run(process.argv[2])));
