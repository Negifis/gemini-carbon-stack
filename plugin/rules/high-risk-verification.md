---
trigger: glob
globs: "**/rust/src/cwg_*.rs, **/rust/src/codex_lane.rs, **/rust/src/safety_guards.rs, **/rust/src/comment_density_guard.rs, **/rust/src/installer.rs, **/rust/src/gate_inbox.rs, **/rust/src/chip_hooks.rs, **/rust/src/continuity_hook.rs, **/bin/carbon-stack*, **/hooks.json, **/plugin.json, **/mcp_config.json, **/*auth*, **/*crypto*, **/*jwt*, **/*secret*, **/*permission*, **/*rbac*, **/*acl*, **/*security*, **/migrations/**, **/.github/workflows/**, **/Dockerfile*"
---

# High-Risk (`HIGH` / `XHIGH`) Verification Rules

Правила для критических компонентов (хуки, манифесты, безопасность, авторизация, миграции, конкурентность, CI/CD, секреты). Подробные флаги — `~/.gemini/reference/codex-routing.md` и скилл `development-verification`.

1. **Инварианты и структурные правки:** до изменения критического контракта сформулируйте ключевые инварианты и держите изменения атомарными и ревьюируемыми (`схема/контракт -> ядро -> интеграция`; предупреждение `LARGE_DIFF_WARNING` сигнализирует о слишком крупном диффе). С Раунда 2 ревью запрещены заплатки по примеру — чините механизм структурно.
2. **Обязательный линейный контур:**
   - **Тесты:** зелёные релевантные тесты и проверки (без отключения линтеров/тестов).
   - **Simplify ДО ревью:** 1 параллельный прогон 3 фиксированных линз (`simplify-reuse`, `simplify-quality`, `simplify-efficiency`) через `swarm` (`claude-sonnet-5-5-high` → `gemini-4-neon-xhigh` → `gemini-helium-xhigh`, см. скилл `simplify`), обязательное закрытие воркеров `swarm kill` и перепрогон тестов после принятых правок.
   - **Независимое ревью (`carbon-stack codex-lane review`, `1..4` раунда, `BLOCKING_THRESHOLD = HIGH`):** `HIGH` → `gpt-6.2-sol / medium`; `XHIGH` (`--xhigh`) → `gpt-6.3-astra / ultra`. `VERDICT: APPROVED` закрывает сразу. При `Round 4: ESCALATE` — 1 фокусное исследование и `<= 2` прохода `--closure` (`READY` → `verified`/`pr-ready`; при исчерпании — шаг 4).
3. **Протокол `REVISE` и свежесть байтов:** по каждой находке проверьте владеющий слой и потребителей, затем `FIX` (структурно + тест) или `DISPOSE` (`carbon-stack codex-lane dispose` при конфликте с целью или переусложнении ради редкого/синтетического edge-case). Любая правка после `APPROVED`/`READY` требует перезапуска тестов и дельта-раунда.
4. **Восстановление при блокировке гейта (`--fresh-cycle`, лимит 1–2 цикла):** `draft-blocked` или исчерпание раундов ревью на первом цикле не завершает задачу. Изучите корень проблемы по внешним докам/GitHub/веб-практикам, точечно исправьте либо переработайте проблемный компонент без костылей (перед полной переработкой модуля дайте короткий анонс плана, сохраняя совместимость и проверенный функционал), затем прогоните скоупный цикл (QA/UX, свежий `simplify` и `carbon-stack codex-lane review --fresh-cycle`) в свежих независимых сессиях с нулевой памятью прошлых раундов. Допускается не более **1–2** автономных `--fresh-cycle`; если повторный цикл снова не проходит, остановитесь с диагностикой и запросите решение пользователя. `[gate] draft-blocked` допустим при объективном внешнем блокере.
