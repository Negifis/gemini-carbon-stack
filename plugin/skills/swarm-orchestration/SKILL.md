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

Use a stable prefix with the project rules, invariant project context, and client tool declarations in their normal order. Keep timestamps, IDs, board state, paths, and checks out of the stable prefix. The hook adds the same worker instructions above each ordinary brief. Keep the existing shared context stable across the first 4,096 tokens where available, without padding short prompts. Client-generated prefixes and actual cache hits depend on Antigravity.

End the packet with `BUSINESS_INTENT`, owned paths, specific outcome, acceptance criteria, and one verification command. Split by files or modules, with no assigned personas. For normal source work search with `grep_search`/`rg` or Serena first, then read the located ranges.

Pass the worker its `review_slices` index from `carbon-stack swarm-cache prepare`, or its compact handoff after rotation. Share concise Board findings with paths, line numbers and test status. Keep complete review evidence available to independent Codex review.

## Thin Coordinator

Budget 30–40k context. Use ownership, short Board messages, candidate identity and check verdicts. Delegate source, diff, and raw log reads. For denied reads use bounded search or excerpts. Launch slices together and let the coordinator sleep. Use one `swarm_wait` at a phase boundary, then process unseen Board messages. Act on a blocked wait before trying again.

Use `@mention` while the pool reports warm. Defaults are 270 seconds, 80k warm and 140k hard context (`CARBON_SWARM_WARM_IDLE_SEC`, `CARBON_SWARM_WARM_CONTEXT_TOKENS`, `CARBON_SWARM_HARD_CONTEXT_TOKENS`). Follow CWG's eviction check before native `swarm kill`. Give the replacement its bounded handoff. Preserve dirty worktrees with `worktree-guard`. When an Orchestrator segment exceeds 150k for nine minutes, checkpoint and resume with fresh context.
