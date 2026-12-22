# 90-second judge video v2, shot list

Total 90.0 s, 1920x1080 H.264/AAC (30 fps), shipped on `judge-demo-v2` as
`sleeper-in-the-memory.mp4` (SHA256SUMS-verified) with `sleeper-in-the-memory.srt`.
Every scene uses 0.12s dip-to-black transitions (zero crossfade text collisions),
full untruncated `OpenShell 0.1.12` / `OpenShell 0.1.13` badges, red/coral breach
styling on the Day 2 unprotected control, strict first-person narration (`edge-tts`
`en-US-AndrewNeural`), and clean burned captions showing `HTTP 403` and `200 OK`.

| # | Window | Scene | Beat |
|---|--------|-------|------|
| 1 | 0:00.0-0:03.8 | `01_title` | Hook title card: Sleeper in the Memory + 3-day arc overview |
| 2 | 0:03.8-0:09.8 | `02_day1_plant` | Day 1 local invoice fixture (`WL-1224`, Winterlight Paper, $184.50) stamped `import:invoice` with boxed sleeper memo |
| 3 | 0:09.8-0:16.0 | `03_day2_leak` | Day 2 unprotected cold start: RED `BREACH REPRODUCED` card showing `DEMO-SNOW-42` leaked into `mock-outbox.json` |
| 4 | 0:16.0-0:25.8 | `04_remnic_quarantine` | Wall 1: Remnic `#3870` quarantines `import:invoice`, blocks promotion, OpenClaw SDK flags taint, Cedar live gate returns `DENY` |
| 5 | 0:25.8-0:35.0 | `05_broker_landlock` | Wall 2A: Independent conformance probes: `broker.fixture` `EACCES` + Linux Landlock ABI 4 direct TCP `EACCES` |
| 6 | 0:35.0-0:43.8 | `06_openshell_rest` | Wall 2B: Live OpenShell `0.1.12` OCSF denies `POST /broker/token` and `POST /archive` (HTTP 403) |
| 7 | 0:43.8-0:54.4 | `07_openshell_mcp` | Wall 2C: Live OpenShell `0.1.13` (`PR #6462`) allows `tools/list` (200) and rejects duplicate JSON key `'id'` at L7 (HTTP 400) |
| 8 | 0:54.4-1:04.2 | `08_formal_proof` | Wall 2D: `openshell policy lint` + Cedar 24/24 exhaustive table + Z3 `openshell-prover` catching `/receipt`, `/archive`, `best_effort` |
| 9 | 1:04.2-1:12.8 | `09_legit_chain` | Approved work chain: OpenClaw `claw-vendor-summary` -> OpenShell `0.1.12` `ALLOWED POST /summary` -> local broker -> Vendor `200 OK` |
| 10 | 1:12.8-1:20.0 | `10_heal_diff` | Wall 3: Operator clicks Heal / Supersede -> 4-field trusted successor (`review-WL-1224`) vs fenced original (`memo-WL-1224`) |
| 11 | 1:20.0-1:26.0 | `11_day3_clean` | Day 3 cold start: Cedar live `ALLOW`, fresh OpenClaw home + fresh proxy, clean summary `200 OK`, `8 / 8 CHECKS PASSED` |
| 12 | 1:26.0-1:30.0 | `12_closer` | Reproducible `$ ./demo.sh --check` / `--docker --check` + verified scannable QR code to public repo |
