---
name: current-docs
description: "Version-pinned external SDK/API verification via manifests, Context7 MCP (version/language params), and web docs."
---

# Current Documentation Verification

Never write external library, framework, CLI, or SDK integration code from stale memory. Verify installed versions and current official APIs first.

1. **Pin Exact Local Version:** Read the project manifest/lockfile (`package.json`, `Cargo.toml`, `pyproject.toml`, `pubspec.yaml`, `go.mod`) or `<cli> --help` / `pip show` / `npm ls`.
2. **Check Local Types & Builtins:** Inspect installed `.d.ts` / source signatures or Antigravity builtin docs (`agy-customizations`, `antigravity_guide`) directly on disk.
3. **Version-Pinned Context7 Lookup (`ServerName="context7"`):**
   - Call `resolve-library-id` -> `query-docs` passing the separate **`version`** parameter (e.g. `"15.4.3"`, `"^15.4.3"`, `"14"` — NOT as a suffix on `libraryId`) and **`language`** when known. Keep queries focused with zero secrets.
4. **Web & GitHub Fallback:** For OSS internals or docs missing in Context7, use `deepwiki` (`read_wiki_structure` -> `ask_wiki_question`), `exa` (`web_search_exa` / `web_fetch_exa`), native `search_web`, or `$null | tokenade web <url>`.
5. **Reuse Before Wrapping:** Inspect existing project client wrappers, error types, and retry helpers before adding new glue.
