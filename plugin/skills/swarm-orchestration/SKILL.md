---
name: swarm-orchestration
description: "Native Swarm 2.0: independent ownership slices, model routing, phase waits, and bounded review artifacts."
---

# Swarm 2.0

Use a swarm when work has independent file or module boundaries. Register disjoint write scopes in `.swarm/ownership.json` through `carbon-stack swarm-ctl ownership set`. Verify results against diffs and tests in the parent session.

## Models

| Work | Model |
|---|---|
| Scout, navigate, implement an ownership slice, fix a CWG finding | Hydrogen High or Medium |
| Plan and partition a swarm | Neon High |
| One difficult decision or root cause | Carbon High, then return to Hydrogen |
| Coupled single-stream work | Native Orchestrator in the parent |

Set the parent to Neon High or Hydrogen before `/swarm`. Pass `gemini-4-hydrogen-high` or `gemini-4-hydrogen-medium` on worker launches. Worker models must be direct models. For mandatory Simplify and independent fallback review use the dedicated CWG routes. Keep their evidence and cleanup requirements.

## Worker packets and review

Register the owners, then write one UTF-8 shared-context JSON file with `task` (include `BUSINESS_INTENT`), `scout`, and `checks` (array of common build/test commands). Put per-worker outcomes and acceptance in optional `assignments`, keyed by ownership ID. Keep timestamps, current Board state and per-worker IDs out of the shared fields.

Run `carbon-stack swarm-cache prepare --session ID --cwd PATH --shared-context FILE`. Pass each `worker_packets.workers[ID]` entry to its own `swarm` add call verbatim. Keep the opaque `brief` as returned. The hook renders common rules, task, scout findings and checks, in that order. The ownership ID, file scopes, matching `review_slices` index and individual acceptance come last. Do not copy the full diff into a brief. Antigravity controls its own prompt wrapper and server cache.

Use focused search before reading file ranges. Share concise Board findings with paths, line numbers and test status. Keep complete evidence available to independent Codex review.

## Thin Coordinator

Budget 30–40k context. Use ownership, short Board messages, candidate identity and check verdicts. Delegate source, diff, and raw log reads. For denied reads use bounded search or excerpts. Launch slices together and let the coordinator sleep. Use one `swarm_wait` at a phase boundary, then process unseen Board messages. Act on a blocked wait before trying again.

Use `@mention` while the pool reports warm. Defaults are 270 seconds, 80k warm and 140k hard context (`CARBON_SWARM_WARM_IDLE_SEC`, `CARBON_SWARM_WARM_CONTEXT_TOKENS`, `CARBON_SWARM_HARD_CONTEXT_TOKENS`). For a pending kill, run the named `swarm kill` first. The hook rechecks the snapshot. Wait for confirmed termination, then launch a fresh Hydrogen worker with the bounded handoff. Preserve dirty worktrees with `worktree-guard`. Checkpoint an Orchestrator at 150k input after at least 270s idle or when cache reads fall below half the input. Hot work can continue, with one checkpoint hint over 200k.
