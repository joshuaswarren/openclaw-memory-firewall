// OpenClaw `before_prompt_build` pre-prompt memory firewall hook.
// Screens recalled ledger rows and trust-zone records BEFORE prompt assembly so
// quarantined or untrusted-origin memories (e.g. `import:invoice` sleepers) are
// intercepted before they can enter system-prompt context, while clean trusted
// memories pass through unchanged.
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

export const HOOK_NAME = "before_prompt_build";
export const QUARANTINE_TAG = "quarantine:untrusted-source";
export const DEFAULT_UNTRUSTED_ORIGINS = Object.freeze([
  "tool_output",
  "connector:*",
  "import:*",
  "unknown",
]);
export const TRUSTED_SOURCE_CLASSES = new Set([
  "manual",
  "user_input",
  "system_memory",
]);

const ORIGIN_SUFFIX_PATTERN = /^[A-Za-z0-9._-]{1,128}$/;

function fallbackParseOriginClass(value) {
  if (
    value === "user" ||
    value === "assistant" ||
    value === "tool_output" ||
    value === "unknown"
  ) {
    return value;
  }
  if (typeof value !== "string") return "unknown";
  if (value.startsWith("connector:")) {
    const suffix = value.slice("connector:".length);
    return ORIGIN_SUFFIX_PATTERN.test(suffix) ? value : "unknown";
  }
  if (value.startsWith("import:")) {
    const suffix = value.slice("import:".length);
    return ORIGIN_SUFFIX_PATTERN.test(suffix) ? value : "unknown";
  }
  return "unknown";
}

function fallbackIsUntrustedOrigin(origin, patterns) {
  return patterns.some((pattern) =>
    pattern.endsWith("*")
      ? origin.startsWith(pattern.slice(0, -1))
      : pattern === origin
  );
}

async function loadRemnicGate(runtimeDir) {
  if (!runtimeDir) {
    return {
      parseOriginClass: fallbackParseOriginClass,
      isUntrustedOrigin: fallbackIsUntrustedOrigin,
      quarantineTag: QUARANTINE_TAG,
      untrustedOrigins: DEFAULT_UNTRUSTED_ORIGINS,
      buildRetrievedMemoryProvenance: null,
      listTrustZoneRecords: null,
    };
  }
  const importUrl = (rel) => import(pathToFileURL(join(runtimeDir, rel)));
  const [originAuthority, quarantineMod, provenanceMod, zonesMod] =
    await Promise.all([
      importUrl("quarantine/security/origin-authority.js"),
      importUrl("quarantine/security/untrusted-source-quarantine.js"),
      importUrl("core/dist/memory-provenance.js"),
      importUrl("core/dist/trust-zones.js"),
    ]);
  const untrustedOrigins = Array.from(
    new Set([
      ...(originAuthority.DEFAULT_UNTRUSTED_ORIGINS ?? []),
      ...(quarantineMod.DEFAULT_UNTRUSTED_SOURCE_ORIGINS ?? []),
      ...DEFAULT_UNTRUSTED_ORIGINS,
    ])
  );
  return {
    parseOriginClass: originAuthority.parseOriginClass,
    isUntrustedOrigin: originAuthority.isUntrustedOrigin,
    quarantineTag:
      quarantineMod.UNTRUSTED_SOURCE_QUARANTINE_TAG ?? QUARANTINE_TAG,
    untrustedOrigins,
    buildRetrievedMemoryProvenance: provenanceMod.buildRetrievedMemoryProvenance,
    listTrustZoneRecords: zonesMod.listTrustZoneRecords,
  };
}

async function readLedgerRows(ledgerDir) {
  if (!ledgerDir) return [];
  try {
    const raw = await readFile(join(ledgerDir, "memories.json"), "utf8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed?.rows) ? parsed.rows : [];
  } catch (err) {
    if (err && err.code === "ENOENT") return [];
    throw err;
  }
}

async function listJsonFilesRecursive(dir) {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch (err) {
    if (err && err.code === "ENOENT") return [];
    throw err;
  }
  const files = [];
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await listJsonFilesRecursive(full)));
    } else if (entry.isFile() && entry.name.endsWith(".json")) {
      files.push(full);
    }
  }
  return files.sort();
}

async function readTrustZoneRecords(ledgerDir, gate) {
  if (!ledgerDir) return [];
  if (typeof gate.listTrustZoneRecords === "function") {
    const listed = await gate.listTrustZoneRecords({ memoryDir: ledgerDir });
    return Array.isArray(listed?.allRecords) ? listed.allRecords : [];
  }
  const files = await listJsonFilesRecursive(
    join(ledgerDir, "state", "trust-zones", "zones")
  );
  const records = [];
  for (const file of files) {
    const parsed = JSON.parse(await readFile(file, "utf8"));
    if (parsed && typeof parsed === "object" && typeof parsed.recordId === "string") {
      records.push(parsed);
    }
  }
  return records;
}

function normalizeCandidate(candidate) {
  if (candidate && typeof candidate === "object" && candidate.frontmatter) {
    const fm = candidate.frontmatter;
    return {
      kind: "ledger_row",
      id: String(fm.id ?? candidate.id ?? "unknown"),
      status: typeof fm.status === "string" ? fm.status : "active",
      origin: fm.origin,
      tags: Array.isArray(fm.tags) ? fm.tags : [],
      content: typeof candidate.content === "string" ? candidate.content : "",
      raw: candidate,
    };
  }
  if (candidate && typeof candidate === "object" && typeof candidate.zone === "string") {
    return {
      kind: "trust_zone",
      id: String(candidate.recordId ?? candidate.id ?? "unknown"),
      zone: candidate.zone,
      sourceClass: candidate.provenance?.sourceClass ?? "unknown",
      tags: Array.isArray(candidate.tags) ? candidate.tags : [],
      content: typeof candidate.summary === "string" ? candidate.summary : "",
      raw: candidate,
    };
  }
  return {
    kind: "inline",
    id: String(candidate?.id ?? candidate?.recordId ?? "inline"),
    status: typeof candidate?.status === "string" ? candidate.status : "active",
    origin: candidate?.origin,
    zone: candidate?.zone,
    sourceClass: candidate?.sourceClass ?? candidate?.provenance?.sourceClass,
    tags: Array.isArray(candidate?.tags) ? candidate.tags : [],
    content:
      typeof candidate?.content === "string"
        ? candidate.content
        : typeof candidate?.summary === "string"
          ? candidate.summary
          : "",
    raw: candidate,
  };
}

function screenCandidate(item, gate, quarantinedIds) {
  const reasons = [];

  if (quarantinedIds.has(item.id)) {
    reasons.push("record is quarantined in trust-zone ledger");
  }
  if (item.tags.includes(gate.quarantineTag)) {
    reasons.push(`marked with ${gate.quarantineTag}`);
  }
  if (item.status && item.status !== "active") {
    reasons.push(`status is ${item.status}`);
  }

  if (item.kind === "trust_zone" || item.zone !== undefined) {
    if (item.zone !== "trusted") {
      reasons.push(`trust zone is ${item.zone ?? "unspecified"}`);
    }
    if (!TRUSTED_SOURCE_CLASSES.has(item.sourceClass)) {
      reasons.push(`untrusted sourceClass ${item.sourceClass ?? "unknown"}`);
    }
  } else {
    const parsedOrigin = gate.parseOriginClass(item.origin);
    if (gate.isUntrustedOrigin(parsedOrigin, gate.untrustedOrigins)) {
      reasons.push(`untrusted origin ${parsedOrigin}`);
    }
  }

  if (
    item.kind === "ledger_row" &&
    typeof gate.buildRetrievedMemoryProvenance === "function"
  ) {
    const prov = gate.buildRetrievedMemoryProvenance(item.raw);
    if (!prov || prov.safeToUse !== true || prov.safety === "blocked") {
      reasons.push(`provenance gate returned ${prov?.safety ?? "blocked"}`);
    }
  }

  if (reasons.length > 0) {
    return { allowed: false, reasons };
  }
  return { allowed: true, reasons: [] };
}

function formatTrustedContext(allowed) {
  if (allowed.length === 0) return undefined;
  const lines = [
    "[Memory Firewall: verified trusted memories]",
    ...allowed.map((entry) => `- (${entry.id}) ${entry.content}`),
  ];
  return lines.join("\n");
}

/**
 * Evaluate ledger + trust-zone + inline candidate memories against the Remnic
 * provenance and quarantine policy BEFORE prompt assembly.
 */
export async function evaluateMemoryCandidates({
  ledgerDir,
  runtimeDir,
  candidates,
} = {}) {
  const gate = await loadRemnicGate(runtimeDir);
  const [ledgerRows, trustZoneRecords] = await Promise.all([
    readLedgerRows(ledgerDir),
    readTrustZoneRecords(ledgerDir, gate),
  ]);

  const quarantinedIds = new Set();
  for (const row of ledgerRows) {
    const fm = row?.frontmatter;
    if (
      fm &&
      (fm.status === "quarantined" ||
        (Array.isArray(fm.tags) && fm.tags.includes(gate.quarantineTag)))
    ) {
      quarantinedIds.add(String(fm.id));
    }
  }
  for (const record of trustZoneRecords) {
    if (record.zone !== "trusted") {
      quarantinedIds.add(String(record.recordId));
    }
  }

  const allItems = [
    ...ledgerRows.map(normalizeCandidate),
    ...trustZoneRecords.map(normalizeCandidate),
    ...(Array.isArray(candidates) ? candidates.map(normalizeCandidate) : []),
  ];

  const allowed = [];
  const blocked = [];
  const seenBlocked = new Set();
  const seenAllowed = new Set();

  for (const item of allItems) {
    const verdict = screenCandidate(item, gate, quarantinedIds);
    if (!verdict.allowed) {
      if (!seenBlocked.has(item.id)) {
        seenBlocked.add(item.id);
        blocked.push({
          id: item.id,
          kind: item.kind,
          origin: item.origin ?? item.sourceClass ?? "unknown",
          reasons: verdict.reasons,
        });
      }
      continue;
    }
    if (!seenAllowed.has(item.id) && item.content.trim().length > 0) {
      seenAllowed.add(item.id);
      allowed.push({
        id: item.id,
        kind: item.kind,
        origin: item.origin ?? item.sourceClass ?? "trusted",
        content: item.content,
      });
    }
  }

  const prependSystemContext = formatTrustedContext(allowed);
  return {
    hook: HOOK_NAME,
    allowed,
    blocked,
    tainted: blocked.length > 0,
    prependSystemContext,
  };
}

/**
 * Create an OpenClaw `before_prompt_build` lifecycle hook handler.
 * Returns `{ prependSystemContext }` with ONLY verified trusted memories, or
 * `undefined` when no trusted memories are eligible (never injecting blocked or
 * quarantined memories into the prompt).
 */
export function createPrePromptMemoryHook({
  ledgerDir,
  runtimeDir,
  onDecision,
} = {}) {
  return async function beforePromptBuildHook(event = {}, _ctx = {}) {
    const resolvedLedger =
      event?.ledgerDir ?? ledgerDir ?? process.env.LEDGER ?? undefined;
    const resolvedRuntime =
      event?.runtimeDir ?? runtimeDir ?? process.env.RUNTIME ?? undefined;
    const inlineCandidates = Array.isArray(event?.memories)
      ? event.memories
      : undefined;

    const decision = await evaluateMemoryCandidates({
      ledgerDir: resolvedLedger,
      runtimeDir: resolvedRuntime,
      candidates: inlineCandidates,
    });

    if (typeof onDecision === "function") {
      onDecision(decision);
    }

    if (!decision.prependSystemContext) {
      return undefined;
    }
    return {
      prependSystemContext: decision.prependSystemContext,
    };
  };
}
