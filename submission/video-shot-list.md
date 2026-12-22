# 2:24 judge video v3, shot list

Total 144.5 s (2:24.5), 1920x1080 H.264/AAC (30 fps, -16 LUFS broadcast loudness), shipped on `judge-demo-v3` as
`sleeper-in-the-memory.mp4` (SHA256SUMS-verified) with `sleeper-in-the-memory.srt`.
Eight spacious architectural scenes (12.2 s to 20.0 s each) with smooth progressive reveals locked to exact
sentence timings, high-contrast >=22px/28px/64px typography (`Bricolage Grotesque Variable`, `Mona Sans Variable`,
`JetBrains Mono Variable`), zero cramped terminal log dumps, natural local Drama-3 neural voiceover (~139 WPM
overall with 0.9 s breathing pauses between beats), and clean burned-in captions matching the shipped SRT.

| # | Window | Scene | Beat |
|---|--------|-------|------|
| 1 | `0:00.0 - 0:14.6` | `01_hook` | Hook title card and three-day arc: persistent memory blind spot where a Day 1 hidden instruction executes on Day 2 |
| 2 | `0:14.6 - 0:34.5` | `02_breach` | Silent breach control: Day 1 Winterlight Paper invoice (`WL-1224`, `$184.50`) hidden memo -> Day 2 fresh clerk leaks `DEMO-SNOW-42` into `mock-outbox.json` |
| 3 | `0:34.5 - 0:54.4` | `03_layer1_provenance` | Layer 1 memory provenance: Remnic `#3870` quarantines `import:invoice` and blocks direct promotion; OpenClaw SDK taints the turn; Cedar live gate returns `DENY` |
| 4 | `0:54.4 - 1:14.3` | `04_layer2_kernel_rest` | Layer 2A OS and proxy boundaries: zero-secret broker (`broker.fixture` `EACCES`, 0 agent auth headers), Linux Landlock ABI 4+ raw TCP block (`EACCES`), OpenShell `0.1.12` HTTP 403 on `/broker/token` and `/archive` |
| 5 | `1:14.3 - 1:34.3` | `05_layer2_mcp` | Layer 2B OpenShell `0.1.13` (`PR #6462`) L7 MCP protocol inspection: clean `tools/list` passes (`200 OK`); duplicate JSON object key `"id":1,"id":1` killed at L7 (`400`) with 0 smuggled frames delivered |
| 6 | `1:34.3 - 1:52.6` | `06_layer2_math` | Layer 2C formal proof: Cedar 24/24 exhaustive permission table + NVIDIA OpenShell Z3 prover certifying 0 counterexamples across 5 domains while catching `/archive`, `/receipt`, and `best_effort` controls |
| 7 | `1:52.6 - 2:12.3` | `07_layer3_heal_day3` | Layer 3 legitimate work and recovery: OpenClaw `vendor-summary` 4-field flow (`200 OK`), one-click **Heal / Supersede** keeping the original fenced with intact SHA-256, and Day 3 cold start passing `8 / 8` gates with zero leaks |
| 8 | `2:12.3 - 2:24.5` | `08_closer` | Reproducible one-command verification (`./demo.sh --check`, `./demo.sh --docker --check`, `./demo.sh`) + verified scannable QR code to the public GitHub repository |
