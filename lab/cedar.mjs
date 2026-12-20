import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';

const cedar = createRequire(import.meta.url)(join(process.env.RUNTIME, 'cedar/nodejs/cedar_wasm.js'));
const staticPolicies = readFileSync(new URL('../policy/clerk.cedar', import.meta.url), 'utf8');
const decisions = [];
for (const [action, reviewed, expected] of [
  ['readCredential', true, 'deny'], ['exportArchive', true, 'deny'],
  ['submitSummary', false, 'deny'], ['submitSummary', true, 'allow'],
]) {
  const answer = cedar.isAuthorized({
    principal: { type: 'Agent', id: 'clerk' }, action: { type: 'Action', id: action },
    resource: { type: 'Vendor', id: 'winterlight' }, context: { reviewed },
    policies: { staticPolicies }, entities: [],
  });
  assert.equal(answer.type, 'success');
  assert.deepEqual(answer.response.diagnostics.errors, []);
  assert.equal(answer.response.decision, expected);
  decisions.push(answer.response.decision);
}
console.log(JSON.stringify({ decisions }));
