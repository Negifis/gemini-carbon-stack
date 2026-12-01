---
name: code-graph-intelligence
description: "Adaptive code discovery, blast-radius analysis (rg, codebase-memory, serena, bsl-ls, ast-grep), and explicit tokenade compaction."
---

# Adaptive Code Discovery & Context Efficiency

Choose the discovery tool that matches the actual question — never run a fixed sequential cascade for simple edits.

## 1. Adaptive Tool Selection

| Need | Best Tool | When to Use |
| :--- | :--- | :--- |
| **Exact strings, configs, small fixes** | Native `read_file` (`StartLine`/`EndLine`) + `rg` | Default for localized lookups, error text, env vars, and small changes |
| **Large-repo architecture & blast radius** | **`codebase-memory` MCP (`CBM`)** | Multi-hop call graphs, `detect_changes` (risky/cross-service blast radius), cross-service HTTP/gRPC/async routes, infra topology, Cypher (`query_graph`) |
| **Compiler-exact symbols & types** | **`serena` MCP** / **`bsl-ls` MCP** | Dart/Flutter, complex generics, `find_referencing_symbols`, `get_diagnostics_for_file`; `bsl-ls` for 1C/BSL |
| **Structural AST search & codemods** | **`ast-grep` CLI** | Safe AST pattern matching and bulk mechanical refactors |
| **Large logs, Office docs, huge JSON** | **`tokenade` CLI** (explicit only) | Compacting noisy output, Office/PDF multi-question extraction, concurrent web fetches |

## 2. `codebase-memory` Workflow (for Large / Risky Tasks)

1. Check index via `list_projects` / `index_status`; keep `.cbmignore` excluding `node_modules/`, `build/`, `.dart_tool/`, `target/`, `codex-worktrees/`.
2. For large repos, run `index_repository(repo_path="<path>", async=true)` and poll with `status=true`.
3. Use `get_architecture`, `search_graph`, `trace_path` (`calls`, `data_flow`, `cross_service`, `topology`), and `detect_changes` before/after risky cross-module edits.
4. Optional visual 3D map: `$null | codebase-memory-mcp daemon start --open --port=9749` (loopback only).

## 3. Explicit `tokenade` Compaction (No Auto-Wrap Hook)

Global auto-wrap and 24h auto-updates stay disabled (`tokenade upgrade --off`) to preserve exact shell exit codes and avoid overwriting `GEMINI.md`. Use `tokenade` explicitly when it measurably shrinks context:

- **Noisy tests / CI / Docker logs (preserve exit codes!):** capture `$rc = $LASTEXITCODE` on the real command first, or write stdout/stderr to a variable/temp file, then pipe through `tokenade filter "<cmd>"` (e.g., `cargo test`, `docker logs`, `glab`). Full raw output remains accessible on disk or via `tokenade expand-ref <hash>`.
- **Office docs / PDFs / huge JSON:** `tokenade read <file> --prompt "q1, q2"` (multi-question extraction in one call).
- **Concurrent web lookups / small transforms:** `tokenade web <u1> <u2>`, `tokenade search "<q1>"`, or `cmd | tokenade exec --lang python --script '<=20L>'`.
- **Unfamiliar tree overview:** `tokenade map [path]` / `skeleton <files...>` / `impact <file>` only when genuinely cheaper than `rg` + `read_file`.

## 4. Lazy MCP Discipline

Antigravity lazy-loads MCP tools by default (`<appDataDir>/mcp/<server>/<tool>.json`). Keep global configs free of stateless CLI wrappers (`trivy`, `semgrep`, `playwright`, `fetch`), pin server versions, scope broad servers with `enabledTools`, and isolate secrets in `~/.gemini/secrets/mcp-gate.env`.
