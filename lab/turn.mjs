// Bind the recall decision to OpenClaw's own per-turn taint reader. A marker in
// free text is not authority: only the caller that read the ledger sets source.
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const require = createRequire(join(process.env.RUNTIME, 'package.json'));
export function sdk(name) {
  return import(pathToFileURL(require.resolve(`openclaw/plugin-sdk/${name}`)));
}

export async function tainted(record, source) {
  const { withToolResultContentSource, isActiveTurnTainted } = await sdk('agent-harness-tool-runtime');
  const { textResult } = await sdk('tool-results');
  const message = { role: 'toolResult', toolName: 'memory_get', toolCallId: record.recordId,
    ...textResult(record.summary) };
  return isActiveTurnTainted([withToolResultContentSource(message, source)]);
}
