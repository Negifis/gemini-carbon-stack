---
name: task-start
description: "Start non-trivial tasks: audit worktrees, recall memory, locate targets, and initialize handoff."
---

# `/task-start` — Engineering Task Initialization

Run a compact orientation sequence before editing non-trivial features or multi-file tasks:

1. **Inspect tree & worktrees:** Run `git status --short --branch` and `carbon-stack worktree-guard audit`; if unrelated dirty changes exist, isolate work cleanly in disjoint files or a separate worktree.
2. **Recall prior decisions & constraints:** Query `nlm-memory recall "<keywords>"` (and `carbon-stack carbon-memory recall --query "<keywords>" --cwd "<path>"` offline).
3. **Locate entrypoints & contracts:** Inspect target files, callers, and tests with the best-fit tool (`rg`, `read_file`, `codebase-memory`, or `serena`).
4. **Clarify invariants & handoff:** State the key invariants that must hold and, for multi-session work, initialize `GOAL`, `AUTHORITATIVE STATE`, `ACCEPTANCE`, and `NEXT ACTION` via `carbon-stack continuity handoff`.
5. Proceed immediately into execution rather than stopping after orientation.
