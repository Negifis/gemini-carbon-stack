---
name: simplify
description: "Single-pass code simplification with fixed Claude lens prompts via swarm (claude-sonnet-5-5-high -> gemini-4-neon-xhigh -> gemini-4-hydrogen-xhigh): 1x on STANDARD (policy-configurable), 3 parallel lenses on HIGH/XHIGH before review."
---

# Code Simplification (`/simplify`)

A bounded, behavior-preserving polish pass over the changed scope: clearer, more maintainable code that fits the repository. Enforced by `Code Work Gate` (`PreToolUse` fixed-prompt injection & model priority guard, `Stop` gate, and Round 1 `carbon-stack codex-lane review` guard).

## 1. Passes by Risk (Call `swarm` Directly)

This skill explicitly authorizes invoking the native `swarm` tool for simplification so exact models can be pinned:

- **`LOW`:** never required (docs, comments, tests-only, static assets).
- **`STANDARD`:** **1 pass in 1 combined lens** via `swarm` by default (reversibly configurable via `.agents/carbon-gate.json` `require_simplify_on_standard` or `CARBON_STANDARD_SIMPLIFY=off`; a completed 3-lens pass also satisfies `STANDARD`):
  - `swarm(action="add", name="simplify-reviewer", model="claude-sonnet-5-5-high", brief="<scope packet>")`
- **`HIGH` and `XHIGH`:** **mandatory 1 pass in 3 parallel lenses BEFORE Round 1 `codex-lane review`** via `swarm` (launched together in one turn):
  1. `swarm(action="add", name="simplify-reuse", model="claude-sonnet-5-5-high", brief="<scope packet>")`
  2. `swarm(action="add", name="simplify-quality", model="claude-sonnet-5-5-high", brief="<scope packet>")`
  3. `swarm(action="add", name="simplify-efficiency", model="claude-sonnet-5-5-high", brief="<scope packet>")`

## 2. Model Priority & Verified-Outage Fallback Chain

1. **Primary (mandatory first try):** `claude-sonnet-5-5-high` (`Claude Sonnet 5.5 (High)`).
2. **Fallback #1 (ONLY after verified Sonnet error / 0% quota / unavailability):** `gemini-4-neon-xhigh` (`Gemini 4 Neon (XHigh)`).
3. **Fallback #2 (ONLY after verified Sonnet AND Neon failures):** `gemini-4-hydrogen-xhigh` (`Gemini 4 Hydrogen (XHigh)`).
4. **Last-resort native fallback (ONLY when all 3 swarm tiers fail):** `invoke_subagent(TypeName="simplify-reviewer" | "simplify-{reuse,quality,efficiency}-reviewer", Model="inherit", Prompt="<scope packet>")`.
5. **Disallowed:** legacy `flash`/`flash_lite`, `claude-opus-*`, `gemini-4-carbon-*`, empty model, or skipping Sonnet without verified failure evidence.

## 3. Fixed Prompts Only (Auto-Injected via `PreToolUse`)

- Lens instructions are **fixed** verbatim from `plugin/agents/simplify-*.md`. `PreToolUse` (`safety_guards.rs`) deterministically rewrites `brief` via `overwrite` to prepend `[FIXED_SIMPLIFY_LENS: <lane>]`, the verbatim lens prompt, and the swarm board reporting rule.
- Use canonical lens names (`simplify-reviewer`, `simplify-reuse`, `simplify-quality`, `simplify-efficiency`, with optional `-<suffix>` such as `-2` or `-r1` when retrying in a long swarm).
- Pass **only the bounded candidate packet** in `brief` (repo/cwd, changed files/diff range, core invariants, nearby helpers).

## 4. Collect, Apply, Kill & Verify

1. Run **once** after local tests pass (and **before** Round 1 independent review on `HIGH`/`XHIGH`). Never repeat after review approval or during `REVISE` / `--closure` rounds.
2. Wait for worker posts (`swarm_wait(since=<last_seq>, mentions_only=false)`), read findings via `read_board(since=<last_seq>)`, and **kill all simplify workers** via `swarm(action="kill", name="...")` immediately after collecting their reports.
3. Apply only concrete, behavior-preserving improvements; if edits were applied, rerun affected tests/checks.
4. If a required simplify lens fails across retries, record `SIMPLIFY_UNAVAILABLE` and finish finitely with `[gate] draft-blocked`.
