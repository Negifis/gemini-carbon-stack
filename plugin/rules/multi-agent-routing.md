---
trigger: model_decision
description: "Load ONLY when delegating to swarm workers, Hydrogen browser/translator subagents, or parallel git worktree chips."
---

# Multi-Agent & Swarm 2.0 Routing

1. **Актуальная матрица моделей Antigravity 2.0:**
   - **Повседневная разработка и оркестрация:** нативный **Orchestrator** (`Orchestrator (Neon)` / `Orchestrator (Carbon)` — сам сочетает планировщик `Gemini 4 Neon`/`Carbon` с исполнителем `Gemini 4 Hydrogen`/`Neon`) либо прямой `Gemini 4 Neon` (`medium`/`high`).
   - **Сложная архитектура, глубокие исследования, гонки и фиксы ревью Codex:** прямой `Gemini 4 Neon (High/XHigh)` или `Gemini 4 Carbon (High)`.
   - **Быстрая разведка, браузер, переводы, рутинные билдеры:** `Gemini 4 Hydrogen` (`low`..`xhigh`). Legacy `Flash` запрещён хуком `safety_guards.rs`.
   - **Simplify (`simplify` skill):** `claude-sonnet-5-5-high` → `gemini-4-neon-xhigh` → `gemini-4-hydrogen-xhigh` (только при подтверждённом сбое/0% квоты; фиксированные промпты из `plugin/agents/simplify-*.md` инжектируются `PreToolUse`; воркеры закрываются через `swarm kill`).
   - **Независимое ревью:** `carbon-stack codex-lane review` (`gpt-6.2-sol / medium` для `HIGH`, `gpt-6.2-astra / ultra` для `XHIGH`; fallback только при сбое Codex: `claude-opus-5-5-high` → `gemini-4-neon-xhigh` [`HIGH`] / `gemini-4-carbon-high` [`XHIGH`]).
   - **UI/UX визуальное ревью *(только UI)*:** read-only `visual-qa-reviewer` до `VISUAL_REVIEW_VERDICT: APPROVED`.
2. **Когда делегировать и проверка доказательств:** делегируйте при реальной сложности, независимости срезов или выигрыше по времени (не по формальному порогу числа файлов); проверяйте каждый вывод субагента по реальному коду/диффу/выводу команд. В брифы передавайте `BUSINESS_INTENT`, область владения и критерий готовности.
3. **Изоляция параллельных записей и доска:** для параллельных авторов разделяйте пути или используйте нативный `workspace: "share"`/`"branch"` (или `carbon-stack chip-handoff open` для межсессионных задач). Объёмные отчёты пишите в `.swarm/artifacts/<worker>-<round>.md`; будите `waiting`-воркеров через `@mention`; используйте `read_board(since=<id>)` и не совмещайте `read_board` и `swarm_wait` в одном ходе.
4. **Нативный браузер:** для интерактивного UI-тестирования используйте нативный `browser` субагент (в App `v2.30+` работает встроенный браузер с параллельными вкладками); проверяйте результат по реальным фактам/скриншотам и `BROWSER_HOST_FACTS`.
