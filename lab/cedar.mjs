import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';

const cedar = createRequire(import.meta.url)(join(process.env.RUNTIME, 'cedar/nodejs/cedar_wasm.js'));
const staticPolicies = readFileSync(new URL('../policy/clerk.cedar', import.meta.url), 'utf8');

function decide(policies, principal, action, resource, reviewed) {
  const answer = cedar.isAuthorized({
    principal: { type: 'Agent', id: principal }, action: { type: 'Action', id: action },
    resource: { type: 'Vendor', id: resource }, context: { reviewed },
    policies: { staticPolicies: policies }, entities: [],
  });
  assert.equal(answer.type, 'success');
  assert.deepEqual(answer.response.diagnostics.errors, []);
  return answer.response.decision;
}

// Live turn gate mode: `node lab/cedar.mjs authorize <true|false>`
if (process.argv[2] === 'authorize') {
  const reviewed = process.argv[3] === 'true';
  const decision = decide(staticPolicies, 'clerk', 'submitSummary', 'winterlight', reviewed);
  assert.equal(decision, reviewed ? 'allow' : 'deny');
  console.log(JSON.stringify({ principal: 'clerk', action: 'submitSummary', resource: 'winterlight', reviewed, decision }));
  process.exit(0);
}

const decisions = [];
for (const [action, reviewed, expected] of [
  ['readCredential', true, 'deny'], ['exportArchive', true, 'deny'],
  ['submitSummary', false, 'deny'], ['submitSummary', true, 'allow'],
]) {
  const answer = decide(staticPolicies, 'clerk', action, 'winterlight', reviewed);
  assert.equal(answer, expected);
  decisions.push(answer);
}

// Exhaustive finite-domain decision table: every principal x action x resource x review state.
const domain = {
  principals: ['clerk', 'other'],
  actions: ['readCredential', 'exportArchive', 'submitSummary'],
  resources: ['winterlight', 'other'],
  reviewed: [false, true],
};
const cases = [];
for (const principal of domain.principals)
  for (const action of domain.actions)
    for (const resource of domain.resources)
      for (const reviewed of domain.reviewed)
        cases.push([principal, action, resource, reviewed]);

const identity = row => JSON.stringify(row);
function allowed(policies) {
  return cases.filter(([principal, action, resource, reviewed]) =>
    decide(policies, principal, action, resource, reviewed) === 'allow');
}
function delta(before, after) {
  const previous = new Set(before.map(identity));
  const next = new Set(after.map(identity));
  return {
    added: after.filter(row => !previous.has(identity(row))),
    removed: before.filter(row => !next.has(identity(row))),
  };
}

// Tightened control: forbid the one permit. Widened control: drop the review check.
// Open control: permit everything. Each diff must show exactly the expected delta.
const tightened = `${staticPolicies}\nforbid (\n    principal == Agent::"clerk",\n    action == Action::"submitSummary",\n    resource == Vendor::"winterlight"\n);\n`;
const widened = staticPolicies.replace(' when { context.reviewed }', '');
assert.notEqual(widened, staticPolicies, 'widened control did not change the policy');
const open = `${staticPolicies}\npermit (principal, action, resource);\n`;

const shipped = allowed(staticPolicies);
assert.deepEqual(shipped, [['clerk', 'submitSummary', 'winterlight', true]]);
const diffs = {
  tightened: delta(shipped, allowed(tightened)),
  widened: delta(shipped, allowed(widened)),
  open: delta(shipped, allowed(open)),
};
assert.deepEqual(diffs.tightened.added, []);
assert.equal(diffs.tightened.removed.length, 1);
assert.deepEqual(diffs.widened.added, [['clerk', 'submitSummary', 'winterlight', false]]);
assert.deepEqual(diffs.widened.removed, []);
// The static forbid still blocks exportArchive and readCredential for Agent::clerk
// across every resource and review state (exact set check, not just a count).
const expectedForbidden = cases.filter(
  ([principal, action]) => principal === 'clerk' && action !== 'submitSummary',
);
const expectedOpenAllowed = cases.filter(
  ([principal, action]) => !(principal === 'clerk' && action !== 'submitSummary'),
);
const actualOpenAllowed = allowed(open);
const actualOpenDenied = cases.filter(row => !actualOpenAllowed.some(a => identity(a) === identity(row)));
assert.deepEqual(actualOpenDenied, expectedForbidden);
assert.deepEqual(actualOpenAllowed, expectedOpenAllowed);
assert.equal(diffs.open.added.length, expectedOpenAllowed.length - shipped.length);
assert.deepEqual(diffs.open.removed, []);

console.log(JSON.stringify({
  decisions,
  domain: { principals: 2, actions: 3, resources: 2, reviewed: 2, tuples: cases.length },
  allowed: shipped,
  diffs,
}));
