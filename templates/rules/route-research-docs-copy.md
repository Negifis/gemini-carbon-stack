---
trigger: model_decision
description: "External library/SDK documentation lookup, web or OSS research, NotebookLM/project memory, architecture diagrams, or Russian/English editorial copywriting."
---

# Documentation, Research, Diagrams & Editorial Copy Routing

1. **Актуальная документация библиотек и OSS:**
   - Библиотеки и SDK: `context7` через `code-mode` (`resolve-library-id` → `query-docs` с точными `version` и `language`), придерживаясь версий из манифестов проекта (`current-docs`).
   - Публичные GitHub-репо: `deepwiki` через `code-mode`.
   - Веб-поиск: `exa` через `code-mode`, нативный `search_web` или конкурентный `tokenade web`/`search`. При поиске недостающего инструмента или плагина сначала проверьте `search_marketplace`.
2. **Память и знания проекта:** `nlm-memory`, `carbon-stack carbon-memory` (`project-memory`), а для чтения блокнотов — `notebooklm-mcp` (RO через `code-mode`).
3. **Диаграммы и артефакты:** редактируемые схемы и экспорт в PNG/SVG/PDF — `drawio-skill`; автономные HTML/SVG-диаграммы — `diagram-design`; темы для слайдов/документов/отчётов — `theme-factory`.
4. **Тексты и редактура (RU/EN):** чистая проза, UX-копирайтинг, анти-ИИ-шаблоны и русская типографика — `text-quality` (при явном запросе на Ильяхова — `infostyle`).
