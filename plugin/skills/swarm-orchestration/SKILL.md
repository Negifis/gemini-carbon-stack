---
name: swarm-orchestration
description: "Native Swarm 2.0 and subagent delegation: model routing, parent verification, disjoint worktrees, and specialist briefs."
---

# Swarm 2.0 & Subagent Orchestration

Use native Antigravity delegation (`invoke_subagent`, `/swarm`, `/run-workflow`) when tasks split cleanly into independent slices, deep research tracks, or parallel verification — never delegate trivial localized edits just because of file count.

## 1. Core Invariants

- **Evidence, not authority:** Every subagent or worker report is a lead, never self-validating truth. Inspect actual diffs, files, and command output in the parent session before integrating.
- **Clear context & ownership:** Every brief states `BUSINESS_INTENT`, exact writable/read-only boundaries, relevant skills/MCP, and what "done" looks like.
- **No legacy `Flash`:** Never pass `flash` or `flash_lite`; `safety_guards.rs` enforces this automatically.
- **Pointer-on-Board:** Write verbose scout/review details into `.swarm/artifacts/<worker>-<round>.md` and post a short summary + path on the board; read incrementally with `read_board(since=<last_seen_id>)`, and never call `read_board` and `swarm_wait` in the same turn.
- **Stall watchdog:** Stuck `in_flight` workers past `SWARM_STALL_TIMEOUT_SEC` (`240`s) are surfaced via `[Swarm Stall Watchdog]` — restart only the stalled worker instead of polling blindly.

## 2. Live Model Routing Matrix (Antigravity 2.0)

| Phase / Role | Tool / Model | Use Case |
|---|---|---|
| Everyday dev & planning | Native `Orchestrator` (`Orchestrator (Neon)` / `(Carbon)`) or `gemini-4-neon-medium/high` | Native Orchestrator pairs Neon/Carbon planner with Hydrogen/Neon executor automatically |
| Complex architecture, races, Codex review fixes | Direct `gemini-4-neon-high` / `-xhigh` or `gemini-4-carbon-high` | Maximum single-model reasoning depth on every step |
| Fast scouts, mechanical builders, `browser`, `translator` | `gemini-4-hydrogen-low`..`-xhigh` | Rapid parallel scouting, live browser QA, translation, straightforward disjoint edits |
| Mandatory Simplify (fixed Claude lenses) | `swarm` on `claude-sonnet-5-5-high` → `gemini-4-neon-xhigh` → `gemini-4-hydrogen-xhigh` | `STANDARD`: 1× `simplify-reviewer`; `HIGH`/`XHIGH`: 3 parallel lenses (`simplify-reuse`, `simplify-quality`, `simplify-efficiency`) before review; kill after completion |
| Independent Review Escalation | `claude-opus-5-5-high` → `gemini-4-neon-xhigh` (`HIGH`) / `gemini-4-carbon-high` (`XHIGH`) | Only after verified `codex-lane` outage |

## 3. Disjoint Building & Worktree Isolation

Never assign overlapping writable files to concurrent authors in one tree. Prefer native Antigravity `workspace: "share"` or `"branch"` on `swarm` / `invoke_subagent`; use `carbon-stack chip-handoff open` for cross-session handoffs, and always remove dirty worktrees through `carbon-stack worktree-guard remove`. Kill completed workers cleanly via `swarm(action="kill", ...)` before moving to simplify, review, or closure.

## 4. Inline Specialist Brief Templates

- **`frontend-ui-builder` (`gemini-4-neon-high`/`-xhigh`):** Build inside project design tokens/components; cover `loading`, `empty`, `populated`, `error` states, desktop+mobile responsiveness, keyboard/ARIA a11y; use `uiux-and-browser-qa`, `frontend-design`, `modern-web-guidance`, `mobbin_mobbin`; stay inside owned paths; verify build + tests.
- **`test-author` (`gemini-4-neon-medium`/`-high`):** Write contract/regression tests from requirements, verify bug tests fail before fix and pass after fix.
- **`repo-architect-scout` (`gemini-4-neon-high`/`-xhigh`, read-only):** Map contracts, blast radius (`rg`, `codebase-memory`, `serena`), failure modes, and disjoint slice plan into `.swarm/artifacts/`.
- **`root-cause-debugger` (`gemini-4-neon-xhigh`):** Reproduce failure, inspect `git log`/`git blame` and full blocks, fix owning layer with red→green proof.
- **`infra-sre-diagnostician` (`gemini-4-neon-high`/`-xhigh`, strictly read-only):** Triage infra/DB/observability strictly read-only; never mutate live infra.
