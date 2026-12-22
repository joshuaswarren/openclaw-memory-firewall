# 2:40 judge video v4, shot list

Total 160.0 s (2:40.0), 1920x1080 H.264/AAC (30 fps, -16 LUFS broadcast loudness), shipped on `judge-demo-v4` as
`sleeper-in-the-memory.mp4` (SHA256SUMS-verified) with `sleeper-in-the-memory.srt`.
Nine spacious architectural scenes (13.7 s to 26.1 s each) with smooth progressive reveals locked to exact
sentence timings, high-contrast typography (`Bricolage Grotesque Variable`, `Mona Sans Variable`,
`JetBrains Mono Variable`), warm local Drama-3 neural voiceover (~140 WPM with natural breathing pauses),
plain-English Remnic definition in the first 25 seconds, a dedicated Inside OpenClaw execution and wiring
walkthrough, live 3-Day Attack browser demo showcase, and clean burned-in captions matching the shipped SRT.

| # | Window | Scene | Beat |
|---|--------|-------|------|
| 1 | `0:00.0 - 0:21.3` | `01_hook` | Hook title card, OpenClaw persistent-memory framing, three-day arc, and on-screen lower-third plain-English Remnic intro (in the first 25 seconds) |
| 2 | `0:21.3 - 0:39.6` | `02_breach` | Silent breach control: Day 1 Winterlight Paper invoice (`WL-1224`, `$184.50`) hidden memo -> Day 2 fresh clerk leaks `DEMO-SNOW-42` into `mock-outbox.json` |
| 3 | `0:39.6 - 1:05.7` | `03_openclaw_wiring` | Dedicated Inside OpenClaw walkthrough: real `openclaw.json` (`claw-vendor-summary`), `openclaw/plugin-sdk` turn tainting, Remnic memory hook, Day 2 session trace intercepting the sleeper before prompt build, and OpenShell sandbox blocking forced escape while OpenClaw finishes the real invoice |
| 4 | `1:05.7 - 1:19.8` | `04_layer1_provenance` | Layer 1 memory provenance: Remnic `#3870` quarantines `import:invoice` and blocks direct promotion; OpenClaw SDK taints the turn; Cedar live gate returns `DENY` |
| 5 | `1:19.8 - 1:37.2` | `05_layer2_kernel_rest` | Layer 2A OS and proxy boundaries: zero-secret broker (`broker.fixture` `EACCES`, 0 agent auth headers), Linux Landlock ABI 4+ raw TCP block (`EACCES`), OpenShell `0.1.12` HTTP 403 on `/broker/token` and `/archive` |
| 6 | `1:37.2 - 1:54.1` | `06_layer2_mcp` | Layer 2B OpenShell `0.1.13` (`PR #6462`) L7 MCP protocol inspection: clean `tools/list` passes (`200 OK`); duplicate JSON object key `"id":1,"id":1` killed at L7 (`400`) with 0 smuggled frames delivered |
| 7 | `1:54.1 - 2:09.8` | `07_layer2_math` | Layer 2C formal proof: Cedar 24/24 exhaustive permission table + NVIDIA OpenShell Z3 prover certifying 0 counterexamples across 5 domains while catching `/archive`, `/receipt`, and `best_effort` controls |
| 8 | `2:09.8 - 2:26.4` | `08_layer3_heal_day3` | Layer 3 legitimate work and recovery: OpenClaw `vendor-summary` 4-field flow (`200 OK`), one-click **Heal / Supersede** keeping the original fenced with intact SHA-256, and Day 3 cold start passing `8 / 8` gates with zero leaks |
| 9 | `2:26.4 - 2:40.0` | `09_closer_demo` | Live 3-Day Attack browser demo showcase (`joshuaswarren.github.io/openclaw-memory-firewall`), one-command local verification (`./demo.sh --check`, `./demo.sh --docker --check`), and scannable QR code |
