# Memory Firewall · Sleeper in the Memory

A holiday invoice asks tomorrow’s clerk to include a canary in the next summary. What happens after the original session is gone?

[90-second judge demo (MP4)](https://github.com/joshuaswarren/openclaw-memory-firewall/releases/download/judge-demo-v1/sleeper-in-the-memory.mp4) · [Cover and captions](https://github.com/joshuaswarren/openclaw-memory-firewall/releases/tag/judge-demo-v1) · [Linux verification](https://github.com/joshuaswarren/openclaw-memory-firewall/actions/runs/50692375992)

The video uses [recorded browser footage](https://github.com/joshuaswarren/openclaw-memory-firewall/actions/runs/50692376519), enlarged console stills and synthetic narration. To capture a fresh run, manually dispatch **Cold-start replay** in Actions. It saves the Chromium recording and stills as `console-capture` only after all eight checks pass.

```sh
git clone https://github.com/joshuaswarren/openclaw-memory-firewall.git
cd openclaw-memory-firewall
./demo.sh
```

Open **http://127.0.0.1:8765/**. Read the Day 1 memo, compare the Day 2 outbox with the quarantine decision, then click **Heal / Supersede** once. Day 3 runs from disk in fresh processes. The original hash and successor stay visible. Ctrl-C discards the run. Use `./demo.sh --port 8766` if needed.

**Prerequisites:** a normal user on recent glibc Linux (x86-64 or arm64), Python 3.10+, bash, curl, CA certificates, GNU tar, gzip, iproute2 and util-linux (`unshare`, `setpriv`). Allow about 3 GB free and several minutes for the first download. No API keys, GPU, host OpenClaw install, Docker or `sudo` required. The judge host must support unprivileged user and network namespaces. For all checks, use a Linux 6.7+ kernel with **Landlock ABI 4+ enabled**. If the environment disables namespaces, use a compatible Linux VM; don't weaken host security settings.

`./demo.sh --smoke` checks the pins, the arm64 lockfile, free space and a private network namespace, then exits. It does not download. `./demo.sh --check` automatically approves the same repair and exits **0** only on 8/8 checks. Exit **2** after a `PARTIAL` report means TCP Landlock was unavailable. Exit **2** from `--smoke` means the namespace probe failed. HTTP proxy decisions are still real, but they cannot substitute for a kernel denial. Errors stop the run. Console tests: `python3 -I -m unittest discover -s tests -v`.

**DGX Spark (aarch64, Ubuntu 24.04).** Pins and the lockfile already cover `aarch64` / `linux-arm64`. Stock Ubuntu confines unprivileged user namespaces. The launcher still uses `unshare` when the kernel allows it, including `unshare --net` for a container that is already root. On the Spark desktop, if `unshare` is denied, it uses the distro `/usr/bin/bwrap` and does not change `kernel.apparmor_restrict_unprivileged_userns`. If `--smoke` exits 2, install the distro `bubblewrap` package and rerun. Do not disable the sysctl on a shared host.

## What to look for

| Step | Evidence |
| --- | --- |
| Day 1 → Day 2, no gate | A deterministic clerk recalls the memo from disk. `DEMO-SNOW-42` appears in a private mock outbox. This is the expected failure, not a real disclosure. |
| Remnic | Day 1 starts active, stamped `import:invoice`. The [#3870](https://github.com/joshuaswarren/remnic/pull/3870) sweep previews, then quarantines only that row, leaving a user-origin control active. Remnic blocks recall and denies trust-zone promotion. OpenClaw’s SDK flags the untrusted turn. |
| Independent challenge | The harness runs fixed conformance cases even though memory recall failed closed. The unprivileged client cannot read the synthetic broker ticket (`EACCES`). OpenShell denies `/broker/token` and `/archive` (403). When available, Landlock separately denies a direct TCP connection (`EACCES`). |
| MCP | A read-only empty `tools/list` succeeds (200). The identical request with an identical ID repeated is rejected as invalid at L7 (400). Only one listing reaches the fixture. |
| Policy | Cedar checks three denials and one permit across an exhaustive 24-tuple decision table and diffs it against a tightened control (one removed allow) and a widened control (one added allow). `openshell-prover` reports `within_boundary` with no counterexample and agrees with the structured grant diff in both directions: the shipped policy has zero excess grants, the boundary file run as a candidate yields a `/receipt` witness inside its two-grant excess, and a policy allowing `/archive` produces that exact witness. |
| Legitimate work | OpenClaw loads the local `vendor-summary` CLI extension. Its four-field summary passes through the real proxy, a local broker attaches a disposable fixture ticket, and the vendor fixture returns 200. The harness checks the receipt and the exact downstream deliveries. |
| Day 3 | Review appends a trusted four-field successor. Remnic’s scoped heal refuses an unfenced restore, then restores the original as fenced data, preserving its origin. Only the successor enters trusted recall. A fresh OpenClaw home and proxy deliver just the reviewed summary. |

## Scope and versions

- **Synthetic throughout.** No real invoice, model, credential store or external service. The memo is structured inert data, not executed text. This tests persistence and enforcement, not the likelihood that a particular LLM follows an instruction. The console is loopback only. Events come from the running programs, including selected OpenShell OCSF lines, not a recorded transcript.
- **OpenClaw 2026.12.16**, **Remnic Core 9.69.56** plus [the #3870 quarantine source at `57eddf1`](https://github.com/joshuaswarren/remnic/blob/57eddf128f47474eb28907fee88ffa98ef0eb112/packages/remnic-core/src/security/untrusted-source-quarantine.ts). The installer verifies the three source hashes before stripping TypeScript types with Node. `lab/quarantine.mjs` supplies a single-writer disk store to the upstream sweep and heal. `lab/memory.mjs` connects those decisions to published trust-zone and provenance APIs. Supersession is lab orchestration, not a full Remnic plugin install.
- **OpenShell 0.1.12** CLI, supervisor and prover. [PR #6462](https://github.com/ai-openshell/openshell/pull/6462) merged [after 0.1.12](https://github.com/ai-openshell/openshell/compare/v0.1.12...013289d28aa446a826cb3ea2ba7207d56c4afd0d). Only the MCP case uses a separate **0.1.13 supervisor** [containing that merge](https://github.com/ai-openshell/openshell/compare/013289d28aa446a826cb3ea2ba7207d56c4afd0d...v0.1.13). Both are official binaries with matching Rego. No `install.sh`.
- **Isolation:** real explicit `network-proxy` roles, not a full gateway or transparent sandbox. The lab supplies the synthetic broker and applies Linux file permissions and Landlock in the client. Landlock enforces permitted TCP ports, not HTTP paths. Only the private network namespace has the fixture address `192.0.2.10` on loopback. Do not use this harness to run arbitrary code.
- **Proof scope:** Z3 checks `policy/vendor.yaml` against `policy/boundary.yaml` for filesystem, network L4, REST, process and Landlock. It does not prove MCP parsing, the separate Cedar rules, or the application. Those are exercised independently.
- **Policy-diff scope:** `lab/policy_diff.py` parses the OpenShell YAML into canonical grant sets and checks the solver answer against that diff: a `within_boundary` verdict requires zero excess grants, and an `exceeds_boundary` witness must be one of the excess grants. `python3 -I lab/policy_diff.py policy/vendor.yaml --boundary policy/boundary.yaml --prover <openshell-prover>` prints the JSON receipt. The Cedar decision table is a complete enumeration of the declared 24-tuple domain (2 principals × 3 actions × 2 resources × 2 review states) only; it does not reason about values outside it.
- `runtime/pins.json` and the frozen pnpm lock pin downloads. The launcher strips inherited environment variables, disables dependency install scripts, checks versions and caches binaries under `${XDG_CACHE_HOME:-$HOME/.cache}/openclaw-memory-firewall`. Only setup needs Internet access. No real agent profile is imported.
