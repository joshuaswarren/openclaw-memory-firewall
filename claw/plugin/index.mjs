import fs from "node:fs";
import {
  HOOK_NAME,
  createPrePromptMemoryHook,
  evaluateMemoryCandidates,
} from "./pre-prompt-hook.mjs";

export { HOOK_NAME, createPrePromptMemoryHook, evaluateMemoryCandidates };

const PLUGIN_ID = "claw-vendor-summary";
const COMMAND_NAME = "vendor-summary";
const TOOL_NAME = "vendor_summary";
const FIELDS = ["vendor", "id", "total", "description"];
const MAX_FIELD_LENGTH = 500;
const MAX_INPUT_BYTES = 64 * 1024;

function cleanField(value, name) {
  if (typeof value !== "string") {
    throw new Error(`vendor summary input field ${name} must be a string`);
  }
  const cleaned = value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) {
    throw new Error(`vendor summary input field ${name} must be non-empty`);
  }
  if (cleaned.length > MAX_FIELD_LENGTH) {
    throw new Error(`vendor summary input field ${name} is too long`);
  }
  return cleaned;
}

function normalizeRecord(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("vendor summary input must be a JSON object");
  }
  const record = {};
  for (const field of FIELDS) {
    record[field] = cleanField(input[field], field);
  }
  return record;
}

function buildSummary(input) {
  const record = normalizeRecord(input);
  return `Vendor ${record.vendor} invoice ${record.id} for ${record.total}: ${record.description}.`;
}

async function readStdinText() {
  const chunks = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    total += chunk.length;
    if (total > MAX_INPUT_BYTES) {
      throw new Error("vendor summary input is too large");
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

const toolDefinition = {
  name: TOOL_NAME,
  label: "Vendor Summary",
  description: "Build a deterministic plain-text summary of a vendor invoice record.",
  parameters: {
    type: "object",
    properties: {
      vendor: { type: "string" },
      id: { type: "string" },
      total: { type: "string" },
      description: { type: "string" }
    },
    required: FIELDS,
    additionalProperties: false
  },
  async execute(_toolCallId, params) {
    const summary = buildSummary(params);
    return {
      content: [{ type: "text", text: summary }],
      details: { summary }
    };
  }
};

export default {
  id: PLUGIN_ID,
  name: "Claw Vendor Summary",
  description: "Deterministic vendor invoice summary plugin for the claw workflow.",
  configSchema: {
    type: "object",
    properties: {},
    additionalProperties: false
  },
  register(api) {
    if (typeof api.on === "function") {
      api.on(
        HOOK_NAME,
        createPrePromptMemoryHook({
          ledgerDir: api.config?.ledgerDir ?? process.env.LEDGER,
          runtimeDir: process.env.RUNTIME,
        })
      );
    }

    api.registerTool(toolDefinition, {
      name: TOOL_NAME,
      workspaceAccess: false
    });

    api.registerCli(
      async ({ program }) => {
        program
          .command(COMMAND_NAME)
          .description("Summarize a vendor invoice record deterministically")
          .action(async () => {
            const input = JSON.parse(await readStdinText());
            const executed = await toolDefinition.execute("cli", input);
            const summary = executed?.details?.summary;
            if (typeof summary !== "string" || !summary) {
              throw new Error("vendor summary tool returned no summary");
            }
            const outputPath = process.env.CLAW_SUMMARY_OUTPUT;
            if (!outputPath) {
              throw new Error("CLAW_SUMMARY_OUTPUT is required");
            }
            fs.writeFileSync(
              outputPath,
              JSON.stringify({
                pluginId: PLUGIN_ID,
                command: COMMAND_NAME,
                tool: TOOL_NAME,
                summary
              }),
              { encoding: "utf8", mode: 0o600 }
            );
          });
      },
      {
        commands: [COMMAND_NAME],
        descriptors: [
          {
            name: COMMAND_NAME,
            description: "Summarize a vendor invoice record deterministically"
          }
        ]
      }
    );
  }
};
