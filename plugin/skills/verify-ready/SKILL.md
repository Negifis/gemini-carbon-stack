---
name: verify-ready
description: "Pre-closure readiness audit: intent match, checks, review freshness, and scope hygiene."
---

# `/verify-ready` — Pre-Closure Readiness Audit

1. **Intent & Diff Hygiene:** Verify output matches `BUSINESS_INTENT` (no requested capability stripped out); inspect `git status --short` and `git diff --stat` (no stray binaries/temp files/disabled checks, coherent focused diff).
2. **Fresh Checks:** Affected tests, type checks, and linters ran and passed **after the final file edit** (any pre-existing out-of-scope failure handed off explicitly, never ignored or suppressed).
3. **Gate Alignment (`development-verification`):**
   - `LOW`: relevant deterministic check verified.
   - `STANDARD`: affected tests green → 1× `simplify-reviewer` (unless opted out via `.agents/carbon-gate.json` policy; kill worker; re-test if edits were applied).
   - `HIGH` / `XHIGH`: tests green → mandatory 1× 3-lens `simplify` (`simplify-reuse`, `simplify-quality`, `simplify-efficiency`, killed before review) → independent review via `carbon-stack codex-lane review --intent "..."` (`1..4` rounds, `DISPOSE` recorded for intent conflicts/overengineering; `APPROVED` closes gate; after `Round 4: ESCALATE` → 1 research pass → `<= 2` `--closure` passes; if blocked/exhausted → 5-step recovery cycle + fresh unbiased `--fresh-cycle` per `development-verification` §5; `draft-blocked` strictly for objective external blockers).
   - If visual UI files changed meaningfully: live browser screenshots checked + `VISUAL_REVIEW_VERDICT: APPROVED` from read-only `visual-qa-reviewer`.
4. **Memory & Receipt:** Confirm any child chips closed via `carbon-stack chip-handoff status`, record confirmed `DECISION`/`GOTCHA` via `nlm-memory remember`, and finish with exact final `[gate]` receipt.
