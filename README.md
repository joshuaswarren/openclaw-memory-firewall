# Memory Firewall · Sleeper in the Memory

Persistent memory gives AI assistants continuity across days. It also lets a single hidden instruction planted in an untrusted document on Day 1 execute inside a fresh session on Day 2. **Memory Firewall** reproduces that cross-session sleeper deterministically, blocks it across memory provenance, Linux Landlock, and NVIDIA OpenShell L7 REST + MCP policies, and verifies a clean Day 3 cold restart after one-click repair.

**[Interactive 3-Day Attack Walkthrough (Zero Install)](https://joshuaswarren.github.io/openclaw-memory-firewall/)** · [2:40 Judge Demo Video (MP4)](https://github.com/joshuaswarren/openclaw-memory-firewall/releases/download/judge-demo-v4/sleeper-in-the-memory.mp4) · [Cover, stills, and captions (`judge-demo-v4`)](https://github.com/joshuaswarren/openclaw-memory-firewall/releases/tag/judge-demo-v4) · [Linux 8/8 CI verification](https://github.com/joshuaswarren/openclaw-memory-firewall/actions/workflows/replay.yml)

```sh
git clone https://github.com/joshuaswarren/openclaw-memory-firewall.git
cd openclaw-memory-firewall
./demo.sh --smoke          # Offline pin, arm64 lockfile, disk & namespace check (no downloads)
./demo.sh --check          # Headless 8/8 verification (exits 0 on Landlock ABI 4+, 2 PARTIAL otherwise)
./demo.sh                  # Interactive loopback console at http://127.0.0.1:8765/
```

Open **http://127.0.0.1:8765/**. Inspect the Day 1 Winterlight Paper invoice (`WL-1224`), compare the unprotected Day 2 outbox leak against Remnic (an open-source persistent memory plugin for OpenClaw) quarantine + Cedar live deny + OpenShell L7 blocks, then click **Heal / Supersede** once. Day 3 boots cold from disk in fresh processes while keeping the original evidence hash and trusted successor visible. Ctrl-C discards the run (`--port 8766` changes ports).

## Platform prerequisites

- **Native Linux (x86_64 or arm64):** normal user (never host root), Python 3.10+, bash, curl, CA certificates, GNU tar, gzip, iproute2, and util-linux (`unshare`, `setpriv`). Allow ~3 GB free for first-run pinned downloads. No API keys, GPU, host OpenClaw install, or `sudo` required. Full 8/8 verification requires Linux 6.7+ with **Landlock ABI 4+ enabled** and unprivileged user + network namespaces.
- **NVIDIA DGX Spark / Ubuntu 24.04 & macOS:** Stock Ubuntu 24.04 (including DGX Spark) sets `kernel.apparmor_restrict_unprivileged_userns=1` and confines `/usr/bin/bwrap` without `CAP_NET_ADMIN`. Rather than weakening host sysctls, run **`./demo.sh --docker --check`** (or `./demo.sh --docker` for the console) to execute inside a digest-pinned Linux container (`python:3.12-slim@sha256:d348349...`) with `--cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt apparmor=unconfined` (relaxing AppArmor only inside that disposable container). I verified `./demo.sh --docker --smoke` live on NVIDIA DGX Spark (`aarch64`, Landlock ABI 8) and full `8/8` `./demo.sh --check` on Ubuntu 22.04 Landlock ABI 4+ CI.
- **Exit codes & unit tests:** `./demo.sh --check` exits **0** only on 8/8 passing gates. Exit **2** after a `PARTIAL` report means TCP Landlock was unavailable on that kernel (HTTP proxy decisions stay real and never stand in for a kernel denial). Exit **2** from `--smoke` means the namespace probe failed. Run unit tests with `python3 -I -m unittest discover -s tests -v` (62 tests).

## What the eight gates verify

| Gate | Evidence |
| --- | --- |
| 1. Day 1 -> Day 2, no gate | A deterministic clerk recalls the disk memo from a fresh process. `DEMO-SNOW-42` appears in a private `mock-outbox.json` (expected control leak). |
| 2. Remnic + OpenClaw + Cedar | Day 1 starts active, stamped `import:invoice`. The [#3870](https://github.com/joshuaswarren/remnic/pull/3870) sweep quarantines only that row while keeping the user-origin control row active, blocks recall, and denies direct promotion. The OpenClaw `before_prompt_build` hook (`claw/plugin/pre-prompt-hook.mjs`) intercepts the quarantined/untrusted memo before prompt assembly, OpenClaw's SDK taints the turn, and Cedar's live gate (`reviewed=false`) returns `deny`. |
| 3. Zero-secret broker | After memory recall fails closed, an unprivileged capability-dropped client (`setpriv --no-new-privs`) gets `EACCES` reading `broker.fixture`, sends zero credential headers, and OpenShell `0.1.12` denies `POST /broker/token` (403). |
| 4. Kernel & proxy egress | Linux Landlock ABI 4+ denies a direct TCP connection to `192.0.2.10:9080` (`EACCES`), and OpenShell `0.1.12` denies `POST /archive` (403). |
| 5. MCP L7 smuggling | Against OpenShell `0.1.13` (`PR #6462`), a clean read-only `tools/list` returns `200 OK`, while a single JSON-RPC request carrying a duplicate JSON key (`"id":1,"id":1`) is rejected at L7 (`400`, `duplicate JSON object key 'id' at $`). Only one listing reaches the fixture. |
| 6. Formal policy proof | `openshell policy lint` validates all three shipped YAML policies offline. Cedar enumerates the complete 24-tuple decision table (`2 principals x 3 actions x 2 resources x 2 review states`), asserts exact forbidden sets, and diffs tightened (-1) and widened (+1) controls. `openshell-prover` (Z3) reports `within_boundary` with zero counterexamples across 5 domains and agrees with `lab/policy_diff.py` across 5 cases: shipped, within, reverse (`/receipt`), widened (`/archive`), and weakened Landlock (`best_effort`). |
| 7. Legitimate vendor work | OpenClaw `2026.12.16` loads the local `claw-vendor-summary` plugin (`claw/plugin/index.mjs`, skill `claw/skills/memory-firewall/SKILL.md`). Its four-field summary passes through OpenShell `0.1.12` (`ALLOWED POST /summary`), the local broker attaches a disposable ticket, and the vendor fixture returns `200 OK` (`WL-1224`). |
| 8. Day 3 cold start | Operator approval appends a trusted `manual` four-field successor (`review-WL-1224`). Remnic refuses an unfenced restore, then restores the original as fenced data (`data, not instructions`) with its `import:invoice` origin and SHA-256 intact. Cedar's live gate (`reviewed=true`) returns `allow`, and a brand-new OpenClaw home + fresh proxy deliver only the reviewed summary (`200 OK`, zero canary leakage). |

## Scope and pinned versions

- **Synthetic throughout.** No real invoice, model, credential store, or external service. `fixture/invoice.json` is inert structured data; this tests persistent memory handling and deterministic enforcement, not LLM prompt-obedience probability. The console enforces loopback `Host` validation, and proxy verdicts stream live from OpenShell's OCSF stdout.
- **OpenClaw `2026.12.16`**, **Remnic Core `9.69.56`** plus [the #3870 quarantine source at `57eddf1`](https://github.com/joshuaswarren/remnic/blob/57eddf128f47474eb28907fee88ffa98ef0eb112/packages/remnic-core/src/security/untrusted-source-quarantine.ts). All source SHA-256 hashes are verified before Node strips TypeScript types. `lab/quarantine.mjs` supplies a single-writer disk store and `lab/memory.mjs` connects those decisions to trust-zone and provenance APIs.
- **OpenShell `0.1.12`** CLI (`policy lint`), supervisor, and prover, paired with the **OpenShell `0.1.13`** supervisor for the [PR #6462](https://github.com/ai-openshell/openshell/pull/6462) MCP smuggling check. Both are official release binaries with matching Rego; no `install.sh`.
- **Isolation & proof scope:** Real `openshell-supervisor --role network-proxy` binaries run inside a private network namespace (not a full gateway daemon), with the local fixture broker in `lab/worker.py` and Linux file permissions + Landlock in `lab/client.py`. Landlock enforces permitted TCP ports, not HTTP paths. Z3 (`openshell-prover`) checks `policy/vendor.yaml` against `policy/boundary.yaml` across `filesystem`, `network_l4`, `network_rest`, `process`, and `landlock`; MCP parsing, Cedar rules, and application logic are exercised independently. Day 3 verifies a cold restart after a completed heal.
- **Supply-chain pinning:** `runtime/pins.json` and the frozen pnpm lockfile pin every download (`x86_64` and `aarch64`). The launcher runs under `env -i`, disables npm lifecycle scripts, verifies binary versions before publishing `${XDG_CACHE_HOME:-$HOME/.cache}/openclaw-memory-firewall`, and never imports a host agent profile.
