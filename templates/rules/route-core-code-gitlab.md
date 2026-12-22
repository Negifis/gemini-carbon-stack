---
trigger: model_decision
description: "Codebase architecture, cross-module blast-radius analysis, LSP symbol refactoring, AST codemods, or GitLab issues, MRs, and CI pipelines."
---

# Core Code & GitLab Routing

Выбирайте инструмент адаптивно по сложности задачи (без принудительных каскадов). Внешние MCP вызываются через `code-mode` (`search_tools` → `execute_code`).

1. **Обычная разведка и мелкие правки:** нативные `rg` и `read_file`.
2. **Архитектура больших репо и blast radius:** `codebase-memory` через `code-mode` (`get_architecture`, `trace_path`, `detect_changes`, `search_graph`) + скилл `code-graph-intelligence`.
3. **Точные символы, типы и рефакторинг:** `serena` LSP через `code-mode` (`find_symbol`, `find_referencing_symbols`, `find_implementations`, `get_diagnostics_for_file`).
4. **Структурный AST-поиск и массовые замены:** `ast-grep` / `sg` CLI.
5. **GitLab (`gitlab.lemnos.ru`):** `gitlab` через `code-mode` (read-only по умолчанию; перед мутациями покажите план) + `glab` CLI для длинных CI-логов и крупных диффов. Скиллы: `gitlab-workflow`, `gitlab-daily-delivery`.
