# Global Context (Antigravity 2.0)

Core engineering, Code Work Gate, and communication rules live in `gemini-carbon-stack` (`AGENTS.md`); on-demand machine paths, MCP profiles, and Codex flags live in `~/.gemini/reference/environment.md` and `~/.gemini/reference/codex-routing.md`.

## Native-First Tools & Explicit `tokenade`

- Use native `read_file` (supports text, images, PDF, video, audio with `StartLine`/`EndLine`) and `rg` for normal code reading and search.
- Invoke `tokenade` explicitly only when compaction or extraction adds measurable value (auto-wrap hook and 24h auto-updater are off):
  - `tokenade read <office-or-large-file> --prompt "q1, q2"` for multi-question Office/PDF/large-JSON extraction.
  - Capture exit code before piping verbose logs/tests into `tokenade filter "<cmd>"` (or `tokenade exec --lang python --script '<=20L>'`) so exact exit codes are preserved.
  - `tokenade web <u1> <u2>` / `tokenade search "<q1>"` for concurrent compact web fetches.

## Host Defaults

- **Windows PowerShell 5.1 (`run_command`):** no `&&`, `||`, `<<`, `/dev/null` (`$null`), or GNU `sed`/`awk`/`head`/`tail`; close stdin (`$null | <cmd>`).
