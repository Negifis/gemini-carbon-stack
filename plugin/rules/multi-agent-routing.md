---
trigger: model_decision
description: "Load ONLY when delegating to swarm workers, Helium browser/translator subagents, or parallel git worktree chips."
---

# Multi-Agent & Swarm 2.0 Routing

1. **Актуальная матрица моделей Antigravity 2.0:**
   - **Разведка, изолированные правки, исправления CWG/Codex:** `Gemini Helium (High/Medium)`. `Neon (High)` планирует, `Carbon (High)` разбирает одну сложную развилку.
   - **Связная задача:** нативный `Orchestrator` в основном потоке. Перед роем переключите `Neon (XHigh)` на `Neon (High)` или `Helium`. Воркерам задавайте прямую модель. Не используйте legacy `Flash`/`flash_lite` для кодовых и ревью-воркеров (**исключение:** встроенный `browser`-субагент сохраняет свой системный дефолт `flash`, если пользователь не запросил другую модель).
   - **Simplify (`simplify` skill):** `claude-sonnet-5-5-high` → `gemini-4-neon-xhigh` → `gemini-helium-xhigh` (только при подтверждённом сбое/0% квоты; фиксированные промпты из `plugin/agents/simplify-*.md` инжектируются `PreToolUse`; воркеры закрываются через `swarm kill`).
   - **Независимое ревью:** `carbon-stack codex-lane review` (`gpt-6.2-sol / medium` для `HIGH`, `gpt-6.3-astra / ultra` для `XHIGH`; fallback только при сбое Codex: `claude-opus-5-5-high` → `gemini-4-neon-xhigh` [`HIGH`] / `gemini-4-carbon-high` [`XHIGH`]).
   - **UI/UX визуальное ревью *(только UI)*:** read-only `visual-qa-reviewer` до `VISUAL_REVIEW_VERDICT: APPROVED`.
2. **Границы и проверка:** делите работу по `ownership.json`. После статичного префикса передавайте срез, `BUSINESS_INTENT`, результат и команду проверки. Сверяйте выводы по коду и тестам.
3. **Доска:** держите координатор в пределах 30–40k. Сводка и пути в Board, чтение кода и диффа в срезах. Один барьер на фазу без опроса. Протокол вытеснения и передачи замечаний в `swarm-orchestration`.
4. **Нативный браузер:** для интерактивного UI-тестирования используйте нативный `browser` субагент (в App `v2.30+` работает встроенный браузер с параллельными вкладками); проверяйте результат по реальным фактам/скриншотам и `BROWSER_HOST_FACTS`.
