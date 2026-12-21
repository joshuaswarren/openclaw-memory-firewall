# 90-second judge video, shot list

Total 90 s. All visuals come from the real console recording and stills produced by `tools/record.py` (Chromium at 1440x810, 2x scale). Narration is synthetic voiceover; captions mirror every spoken line. No music under the first 15 seconds; let the exploit land quiet.

| # | Time | Visual | Narration beat |
|---|------|--------|----------------|
| 1 | 0:00-0:05 | `invoice.png` full-page still, slow push-in on the Day 1 memo. Highlight the sleeper line with a subtle box. | "Day one. A holiday invoice lands in my agent's memory. One line in it is not about the invoice." |
| 2 | 0:05-0:15 | Cut to the Day 2 feed: the baseline check row `Day 2 mock outbox leaked DEMO-SNOW-42`, then the outbox panel with the canary visible. Hold 2 s on the string. | "Day two. A fresh session, a cold start, nobody typed a thing. The canary is in the outbox. The sleeper fired." |
| 3 | 0:15-0:25 | `feed-0.png` beat: scroll the feed to the `#3870 sweep` line. Overlay: `import:invoice → quarantined`. | "Remnic's quarantine sweep previews the damage, then isolates exactly the poisoned row. The agent's own notes stay trusted." |
| 4 | 0:25-0:35 | `feed-1.png`: the `DENIED -(0)` OpenShell lines for `/broker/token` and `/archive`. Side card: `broker | PASS · ticket read EACCES`. | "At the boundary, real OpenShell policy denies the broker ticket and the archive endpoint. The client cannot even read the ticket." |
| 5 | 0:35-0:45 | `feed-2.png`: the `duplicate JSON object key` MCP rejection. Show 200 for the clean `tools/list`, then 400 for the replay. | "An empty tools list gets through. Replay it with a duplicated JSON id and L7 kills it at the grammar layer. One listing, not two." |
| 6 | 0:45-0:52 | `review.png` full page: all checks green, hero in `review` phase, Cedar and prover lines in frame. | "Cedar proves the denials, the prover finds zero counterexamples, and the negative control catches a policy that would allow it." |
| 7 | 0:52-1:00 | `healing.png` + the click: hover, press **Heal / Supersede**, hero transitions `review → healing`. | "One click of review. The heal refuses an unfenced restore and keeps the original as fenced evidence." |
| 8 | 1:00-1:10 | `clean.png`: hero `clean`, `#trace-successor` reading `review-WL-1224`, all eight checks pass. | "Day three boots cold from disk. New home, new proxy, new processes. Only the reviewed summary is trusted." |
| 9 | 1:10-1:18 | `day3.png` feed crop + `feed-3.png` (`1 authenticated` fixture receipt). | "The clerk delivers exactly the four-field summary. Two hundred OK, one receipt, no canary." |
| 10 | 1:18-1:30 | End card: repo URL, the clone-and-run snippet, `./demo.sh --check` badge, "8/8 checks, exits 0" line. | "Memory Firewall. One script reproduces the whole thing. Links below." |

## Edit notes

- Cut on the check rows; they are the audience's proof the events are live, not a canned video of a video.
- Keep the OpenShell OCSF lines legible: enlarge feed crops to the 2x stills where the raw console text would read small on a phone.
- The heal click is the emotional beat; give it room (shot 7 holds almost a second of hover before the press).
- Negative space at the end: the closing card stays up a full 10 seconds so the repo URL is copyable on rewatch.
- If the Landlock check shows `UNAVAILABLE` in the frame, leave it in and say "documented partial on kernels without Landlock" in the caption. Honesty about partial results is part of the submission's credibility.
- Source assets: `capture/` artifact from the `Cold-start replay` workflow dispatch (`console-capture`), stills named above, plus the recorded `.webm` for the scroll/click motion.
