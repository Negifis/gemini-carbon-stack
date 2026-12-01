---
trigger: model_decision
description: "Auto-load for GitLab, architecture/impact analysis, UI/browser QA, API/security CLI tests, SRE/DB/infra, 1C/BSL, Bitrix24, Jira, diagrams, or OSS/data research."
---

# Engineering Tool Capability Router

Выбирайте инструмент адаптивно по задаче (без принудительных каскадов). Все MCP загружаются лениво по умолчанию — перед первым `call_mcp_tool` читайте схему в `<appDataDir>/mcp/<server>/<tool>.json` (логические профили — `~/.gemini/reference/environment.md`).

| Профиль / Домен | Инструменты (Native / CLI / MCP) | Скилл / Правило |
|---|---|---|
| **`core-code` (поиск, граф, LSP)** | Обычный поиск: `rg`, `read_file`. Архитектура/blast radius больших репо: `codebase-memory` MCP. Точные символы/типы/диагностика: `serena` LSP MCP. AST-поиск/codemod: `ast-grep` CLI. Крупные логи/доки: `tokenade` CLI. | `code-graph-intelligence` |
| **`core-code` (GitLab `gitlab.lemnos.ru`)** | `gitlab` MCP (RO по умолчанию) + `glab` CLI (длинные CI-логи и большие диффы). | `gitlab-workflow` |
| **`ui-frontend` (UI/UX и визуальный QA)** *(только UI)* | Базовый дизайн/a11y/адаптив: `uiux-and-browser-qa`, `frontend-design`, `modern-web-guidance` CLI, `mobbin` MCP; стековые — строго по стеку (`vercel-react-best-practices`, `shadcn-ui`, `figma`, `flutter`). Приёмка: нативный `/browser`, `playwright` CLI (автотесты), `chrome-devtools` MCP (DevTools/LCP/a11y/heap), `odiff` CLI, read-only `visual-qa-reviewer`. | `uiux-design.md`, `uiux-and-browser-qa` |
| **`infra-ops` (AppSec, SRE, БД — RO-first)** | **Stateless CLI:** `trivy` CLI, `semgrep` CLI (`mcp_env_exec.py --semgrep-scan`), `hurl`, `schemathesis`, `newman`, `nomad` CLI. **Stateful RO MCP:** `kubernetes`, `grafana`, `nomad`, `proxmox`, `zabbix`, `mssql`, `ssh`, `duckdb` (`postgres` — on-demand `@bytebase/dbhub`). | `infra-sre-ops` |
| **`enterprise` (Bitrix24, Jira/Confluence)** | `b24-dev-mcp`, `bitrix24` MCP (RO), `atlassian` MCP (RO). | `enterprise-1c-bitrix-jira` |
| **`1c-bsl` (1С / BSL)** | `bsl-ls` MCP, `bsl-language-server` CLI, `v8std` MCP, `1c-syntax-helper` MCP. | `enterprise-1c-bitrix-jira` |
| **`research` (Доки, веб, данные, диаграммы)** | `context7` MCP (`resolve-library-id` → `query-docs` с `version` и `language`), `deepwiki` MCP, `exa` MCP, нативный `search_web` + `tokenade web`/`search`, `duckdb` MCP, `notebooklm-mcp`, `drawio-skill` / `diagram-design`. | `current-docs`, `project-memory` |

## Инварианты

1. Для рискованных и межмодульных изменений оценивайте blast radius подходящим инструментом (`codebase-memory` `detect_changes`, `serena`, `tokenade impact` или `rg`).
2. В инфраструктуре, БД и GitLab/Jira начинайте строго с read-only; мутации — только с явного подтверждения.
3. При отсутствии нужного инструмента проверьте `search_marketplace`, `exa` и `deepwiki` до написания обходных скриптов.
