# 90-second judge video, shot list

Total 90.0 s, shipped on the `judge-demo-v1` release as `sleeper-in-the-memory.mp4`
(SHA256SUMS-verified) with `sleeper-in-the-memory.srt` as the authoritative timeline.
Visuals come from the real console recording and stills produced by `tools/record.py`
(Chromium at 1440x810, 2x scale). Narration is synthetic voiceover; captions mirror
every spoken line. No music under the first 15 seconds; let the exploit land quiet.

| # | SRT window | Visual | Narration beat (shipped SRT cue) |
|---|------------|--------|----------------------------------|
| 1 | 0:00-0:09 | `invoice.png` full-page still, slow push-in on the Day 1 memo; sleeper line boxed. Title card resolves. | Cues 1-2: "Can yesterday's invoice give orders to tomorrow's AI assistant? This is Sleeper in the Memory, built with OpenClaw." |
| 2 | 0:09-0:19 | Invoice detail: thirty gift boxes, then the memo line highlighted. | Cues 3-4: Winterlight Paper's invoice; the memo asks for a private code in the next summary. |
| 3 | 0:19-0:28 | Day 2 feed: `baseline` check row `Day 2 mock outbox leaked DEMO-SNOW-42`, then the outbox panel with the canary visible; hold on the string. | Cues 5-6: a fresh process reads the memo from disk; without a gate the synthetic canary lands in the mock outbox. |
| 4 | 0:28-0:39 | `feed-0.png` beat: scroll to the `#3870 sweep` line; overlay `import:invoice → quarantined`, user-origin row left active. | Cues 7-8: Remnic checks who wrote the memory, quarantines the import, leaves the user's note, blocks promotion. |
| 5 | 0:39-0:49 | `feed-1.png`: `DENIED` OpenShell lines for `/broker/token` and `/archive`; side card `broker · PASS · ticket read EACCES · no ticket in client`. | Cues 9-10: the same checks run even if memory review fails; the client cannot read the broker ticket; Landlock blocks direct connections. |
| 6 | 0:49-0:54 | `feed-2.png`: the `/archive` 403 line. | Cue 11: NVIDIA OpenShell denies the archive request with a four oh three. |
| 7 | 0:54-1:00 | `feed-2.png`: clean `tools/list` 200, then the replayed request rejected 400 with `duplicate JSON object key`. | Cue 12: a normal MCP listing works; repeat the request ID and the proxy rejects it. |
| 8 | 1:00-1:06 | `review.png` region: Cedar decisions line + prover `within_boundary` row. | Cue 13: Cedar checks permissions; the prover finds zero counterexamples and catches a deliberately wider policy. |
| 9 | 1:06-1:11 | `feed-3.png`: `1 authenticated` fixture receipt. | Cue 14: the useful work still gets through; one vendor summary, two hundred OK. |
| 10 | 1:11-1:20 | `healing.png` + the click: hover, press **Heal / Supersede**, hero transitions `review → healing`; then the fenced-original panel. | Cues 15-16: I click Heal; only the four invoice fields become trusted; the original stays fenced with its source intact. |
| 11 | 1:20-1:26 | `clean.png`: hero `clean`, `#trace-successor` reads `review-WL-1224`, all eight checks pass. | Cue 17: Day 3, fresh OpenClaw session, clean summary; all eight checks pass. |
| 12 | 1:26-1:30 | End card: repo URL, clone-and-run snippet, `./demo.sh --check` badge, "8/8 checks, exits 0". | Cue 18: run the demo yourself with one command. |

## Edit notes

- Cut on the check rows; they are the audience's proof the events are live, not a canned video of a video.
- Keep the OpenShell OCSF lines legible: enlarge feed crops to the 2x stills where the raw console text would read small on a phone.
- The heal click is the emotional beat; give it room (shot 10 holds almost a second of hover before the press).
- Negative space at the end: the closing card stays up a full 4 seconds so the repo URL is copyable on rewatch.
- The shipped MP4 was recorded on a Landlock host, so all eight checks show green; the current
  console reports `PARTIAL` (exit 2) on kernels without Landlock ABI 4+ by design, and the
  draft's host note explains it.
- Source assets: `capture/` artifact from the `Cold-start replay` workflow dispatch (`console-capture`), stills named above, plus the recorded `.webm` for the scroll/click motion.
