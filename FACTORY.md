# FACTORY.md

This is the factory behind the four stages in this repository: five seats in one Band room, built by one person on a laptop with two consumer subscriptions (Claude Pro and a Google Antigravity plan). No human wrote or edited any stage code.

## The seats

| Seat | Harness and model | What it owns |
|---|---|---|
| lead | Claude Code, claude-sonnet-5-5, medium effort | Reads each stage spec, splits it into numbered tasks, assigns them, decides when a stage is closed. Never writes service code. |
| builder-a | Claude Code, claude-sonnet-5-5, medium | The HTTP server, routing, request validation order, the journal and the Dockerfile for each stage. |
| builder-b | Antigravity (Gemini, the plan default), default effort | The pure domain logic: planning, dependency graph, time handling, validation helpers, and their unit tests. |
| auditor | Claude Code, claude-sonnet-5-5, medium | Writes probes from the spec, independent of the builders, and a reference model to compare answers against. Never edits service code. |
| reviewer | Claude Code, claude-sonnet-5-5, medium | Builds the service in a fresh clone and a fresh container, runs the probes and the organizers' sample checks, and issues a numbered receipt: accept or reject, with the commit it covers. |

Each mandate is in `mandates/`. They describe roles and rules of work only. They say nothing about this challenge.

## How a stage runs

1. The only human input is one message per stage naming the spec file and the stage folder.
2. The lead copies the previous stage into the new folder, then hands the builders numbered tasks and the auditor a probe task.
3. Builders commit small, and each tells the others the hash in the room. Commits carry the seat's own git identity.
4. The auditor's probes and the reviewer's receipts decide. A stage is closed only when the lead cites an accepted receipt that pins the exact commit.
5. When a stage closes, the next spec is opened. The lead refused to open stage 4 while stage 3 was still waiting on a receipt, even when told to proceed.

## How it catches bad results

- Receipt 4 rejected a follow-up planner commit during stage 3. The lead kept the earlier accepted commit (Receipt 3) as the fallback until a fixed version passed Receipt 5.
- In stage 4, builder-b ran the auditor's probes against its code, reported three failures and argued they were probe bugs. The auditor checked each against the spec, agreed, and found a fourth in its own probes.
- In stage 3 the reviewer found the dependency planner too slow at maximum volume and sent it back; builder-b optimized it, and a later round replaced the planner again before it passed.
- Receipt 7 covers the final fix round (below).

## What went wrong, honestly

- **First run was invalid and was discarded.** The seats were created without their mandates loaded, so they had no role instructions and the lead mixed up roles. I moved that run aside and started the whole run again from stage 1 with a new room and an empty repository. This repository and `room.json` are from the second run only.
- **A bug passed every receipt and every probe.** For four stages, `POST /tokens` demanded `team_id` even when ops was rotating the feed or scanner token with only `role`. The organizers' shipped sample checks caught it when I ran them after stage 4 closed (stage 1 failed 1 of 8, stage 4 failed 1 of 6). I then sent the lead a message naming the two failing tests and their error. The seats fixed it in all four stages and the reviewer issued Receipt 7. This was human steering and is listed below.
- **Usage limits stalled the room several times.** Claude seats share one Claude Pro login, which has a five-hour limit. The Antigravity seat has its own quota and ran out three times. When a limit hit, every seat went idle and nothing woke them.

## The fix round touched the organizers' sample checks (read this)

My 16:07 UTC message named the two failing sample tests and their error. The lead then searched the organizers' check files for how `POST /tokens` is called, and its first brief to builder-a quoted three file paths and line numbers from them. Two minutes later the lead withdrew that: it told builder-a not to open any check file, to build from the spec text plus my failure report, and told the reviewer to pass on only failing test names and assertion output. The auditor also declined a request to read the checks. The room log shows no tool call from builder-a or the auditor opening those files. The lead and the reviewer did open them: the reviewer's mandate is to run the organizers' sample checks, and the lead read them before writing the brief. The fix itself follows the stage 1 spec sentence about the body of `POST /tokens` and the role-only body in my report. Judges should weigh this when scoring the fix round.

## Human input beyond the four dispatch messages

Every message I sent to the room after the stage dispatches is listed here. None gave technical direction except the last.

| When (UTC) | What I sent |
|---|---|
| 2026-12-19 about 19:31 | Seats were interrupted by a usage limit that had reset: resume stage 2. |
| 2026-12-20 about 04:56 | Usage limits had reset: continue until stage 4 is closed. |
| 2026-12-20 about 08:14 | The builder-b seat was restarted and is ready: close stage 3, then continue. |
| 2026-12-20 about 14:56 | The room was quiet for hours, limits may have reset: continue. |
| 2026-12-20 about 15:16 | The builder-b seat was restarted, its quota is back: continue. |
| 2026-12-20 about 16:07 | The shipped sample checks fail in stage 1 and stage 4 on `POST /tokens` with a role and no team: fix it. |

I also restarted the builder-b process twice (once at about 07:53 and once at about 15:14 UTC) when it stopped answering. A restart wipes that seat's memory; the lead re-sent its task each time.

## Cost and time

- Time from the first stage 1 dispatch (2026-12-19 16:35 UTC) to Receipt 7 (2026-12-20 16:48 UTC) is about 24 hours of wall clock, most of it idle waiting on usage limits.
- `usage.json`: four Claude Code sessions, all claude-sonnet-5-5. Output tokens 554,656; cache reads about 150.6 million; cache writes about 6.1 million. These sessions were billed to a flat Claude Pro plan, so I paid no per-token cost.
- The Antigravity seat does not appear in `usage.json` (the harness reads only Claude Code and Codex logs). It ran on a flat Google plan. I did not measure its tokens.
- The final shipped checks, run on a fresh clone at commit 945ddf5: stages 1, 2, 3 and 4 all pass, highest contiguous stage 4.

## How to stand it up

1. Install Band Desktop. Create five agents with the harnesses above. Load each mandate as the seat's owner instructions (Claude seats) or as a prefix to the seat's first prompt (Antigravity, which cannot take owner instructions).
2. Run the Claude seats from a clean config folder with no CLAUDE.md, no memory and no skills. Give each seat its own git name and email through environment variables.
3. Antigravity's server takes about 80 seconds to answer the first handshake and Band waits 30. I put a small stdio proxy between them that caches the handshake and the session creation reply. Without it the seat never joins the room.
4. Make a fresh room, add the five seats, send the lead one message naming the stage 1 spec and the folder.

## What I would change

- Run the organizers' sample checks inside the room from stage 1 so a spec misreading is caught at stage 1 and not at the end.
- Add a seat that is not Claude and not Gemini, so a single usage limit cannot stall the room.
- Give the lead a rule to wake idle seats itself after a quiet period, so a human nudge is never needed.

