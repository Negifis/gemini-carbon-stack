---
name: adversarial-review
description: "Pragmatic independent adversarial code review (codex-lane primary, Opus/Neon/Carbon fallback) with non-terminal fresh-cycle recovery."
---

# `/adversarial-review` — Pragmatic Independent Review

**Core principle:** *Review protects the implementation of business requirements — never protects the system from the business requirements themselves.* Machine-level Codex CLI details live in `~/.gemini/reference/codex-routing.md`.

## 1. Pre-Review Hygiene

- Clarify core invariants before editing and keep candidates coherent and reviewable (split oversized cross-cutting changes cleanly before Round 1; `codex-lane` warns non-blockingly on large diffs).
- Complete local tests/checks first, then run the mandatory single-pass 3-lens `simplify` (`simplify-reuse`, `simplify-quality`, `simplify-efficiency` via `swarm` on `claude-sonnet-5-5-high`, fallback `gemini-4-neon-xhigh` -> `gemini-helium-xhigh`, `PreToolUse` injects fixed Claude prompts; kill workers cleanly) **before** Round 1 (`simplify` skill).
- Fix scoped Codex findings on Helium High or Medium. Escalate one disputed design to Neon High or Carbon High.

## 2. Primary Review: OpenAI Codex (`carbon-stack codex-lane`)

Verify Codex availability first (`BypassSandbox=true` required for OpenAI HTTPS API calls & `CARBON_STACK_HOME` state):

```powershell
$null | carbon-stack codex-lane check
```

If `available: true`, run isolated single-lane review with `--intent`:

```powershell
$null | carbon-stack codex-lane review `
  --cwd "<repo_path>" `
  --session "<conversation-id>" `
  --intent "<original user goal, required capabilities, acceptance bar>" `
  --summary "<changes made, touched contracts, verified checks>"
```

- **`HIGH`** uses `gpt-6.2-sol` (`effort=medium`); **`XHIGH`** (`--xhigh`) uses `gpt-6.3-astra` (`effort=ultra`).
- **Compact packet, monotonic narrowing & clean delta resume:** Round 1 sends concise context + `git diff --stat` (inline diff only if `< 25 KB`; explicit `[TRUNCATED]` marker when capped), and narrows monotonically via `round_1_scoped_recovery` (`SCOPED POST-BLOCKER DIFF`) on `--fresh-cycle` recovery/clean redesigns or `round_1_scoped_baseline` (`SCOPED DIFF SINCE APPROVED BASELINE`) on uncommitted follow-ups for matching `HEAD`/tier (`--xhigh` never reuses a `HIGH`-only baseline); Rounds `2..4` and `--closure` automatically resume the same Codex thread with lean remediation interdiff and active `ANTI-BOOMERANG LEDGER`. Do not wrap with short custom `--timeout` values; a local timeout does not burn rounds or permit fallback.

## 3. Fallback Engine (Only on Verified Codex Outage / Unavailability)

Only when `codex-lane check` reports unavailable/open breaker or live Codex outage:
1. Run read-only `claude-opus-5-5-high` via `swarm` (`internal-reviewer`), passing full `BUSINESS_INTENT` and diff (note PowerShell 5.1 syntax rules in the brief and prohibit model self-switching).
2. If `claude-opus-5-5-high` fails or has 0% quota, escalate to `gemini-4-neon-xhigh` (`HIGH`) or `gemini-4-carbon-high` (`XHIGH`) (`adversarial-reviewer` / `adversarial-reviewer-xhigh`), then `swarm kill` reviewers cleanly on completion.

## 4. Handling Verdicts & `REVISE` Protocol

- **`VERDICT: APPROVED`** (rounds `1..4`) -> immediately finish and emit `[gate] verified: HIGH|XHIGH; <candidate and checks>`.
- **`VERDICT: REVISE`** -> **before touching code:**
  1. Formulate the structural invariant & owning layer (at **Round 2+**, replace bypassed regex/heuristic mechanisms structurally — never patch another symptom branch).
  2. Locate all callers/consumers (`rg`, `codebase-memory`, `serena`, or `tokenade impact`) and read affected blocks cleanly.
  3. Decide per finding:
     - **`FIX`:** real `CRITICAL`/`HIGH` implementation bugs or missing proportional safeguards (`PRESERVES_INTENT: YES`, concrete `file:line` trigger) -> fix owning layer + add red→green regression test + rerun affected checks.
     - **`DISPOSE` (Anti-Overengineering stop-brake):** If fixing a finding would require more code than the original task or building a new subsystem (indexers/cursors/caches/background threads) for a rare/synthetic edge case, or if it conflicts with `BUSINESS_INTENT` / is Class C–D noise — STOP and record a disposition instead of bloating code:
       ```powershell
       $null | carbon-stack codex-lane dispose `
         --cwd "<repo_path>" --session "<conversation-id>" `
         --finding "<short title>" --category "<intent-conflict|accepted-risk|no-practical-gain|deferred-improvement>" `
         --reason "<evidence-backed rationale>"
       ```
- **`Round 4: ESCALATE`** -> execute **one** focused research pass, then fix + re-test and run `<= 2` `--closure` passes in the same session (`READY` -> `verified`/`pr-ready`).
- **Gate Blockage / Cycle Exhaustion (`4/4` rounds without `APPROVED` or `2/2` `--closure` `BLOCKED`):** exhausting review rounds or `draft-blocked` is **never** task completion. Execute the 5-step Gate Recovery Cycle (`development-verification` §5): research root cause via docs/GitHub/web, cleanly fix or replace the problematic component without crutches (preserving compatibility), run scoped QA/UX and fresh post-block `simplify`, then launch a completely unbiased Round 1/4 session via `carbon-stack codex-lane review --fresh-cycle` (passing only current `BUSINESS_INTENT`, code, and acceptance criteria with zero memory of prior rounds/verdicts; `codex-lane` automatically diffs only post-blocker changes/redesigns from the prior settled tree). If post-block investigation instead uncovers a genuine external blocker requiring no repo edits (missing owner credentials/access or required owner decision), verify it independently via `carbon-stack codex-lane review --confirm-external-blocker` before closing as `draft-blocked` (`review_unavailable` / `simplify_unavailable` / confirmed `EXTERNAL_BLOCKER:` only).
