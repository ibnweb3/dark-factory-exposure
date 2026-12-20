# Dark Factory: Exposure

A factory of five AI seats in one Band room built the Exposure backend in four stages. No human wrote or edited any stage code.

- **Track:** Exposure
- **Entrant:** ibnweb3 (solo)
- **Seats:** lead, builder-a, builder-b, auditor, reviewer. Four run on Claude Code (claude-sonnet-5-5) and one on Antigravity (Gemini).
- **Result:** stages 1 to 4 are complete. On a fresh clone of commit 945ddf5, the organizers' shipped sample checks pass for all four stages (highest contiguous stage 4). The shipped checks are only part of the full tests, so the judged result may differ.

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | The factory: seats, how a stage runs, what failed, every human message, cost, how to stand it up. Start here. |
| `mandates/` | One file per seat. Each names its harness and model. They are generic. |
| `room.json` | The whole Band room, downloaded unchanged. |
| `usage.json` | Tokens per model for the Claude Code seats. |
| `stage-1/` to `stage-4/` | One complete, buildable service per stage, each extending the one before. Each has a Dockerfile and a RUN.md. |

To run any stage, follow that folder's `RUN.md`. It needs only Docker.

## What to know before you judge

- The first attempt was invalid (seats had no mandates) and was thrown away. This is the second run.
- A `POST /tokens` bug passed all seat review for four stages. I found it with the organizers' sample checks and asked the seats to fix it. That is steering, and it is documented in FACTORY.md with every other message I sent.
