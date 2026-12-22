# Архитектура Gemini Carbon Engineering Stack

## 1. Среда исполнения и точки интеграции

Целевой хост — **Google Antigravity 2.0** (Antigravity App, CLI `agy 1.5.13`, ОС Windows 11, нативный Rust-бинарник `carbon-stack.exe`, внешний `codex-cli 0.160.0`):

- `~/.gemini/config/plugins/gemini-carbon-stack/` — атомарный плагин (`23` навыка, `8` субагентов, `4` правила, `1` группа хуков; валидируется через `agy plugin validate --strict` без ручного редактирования приватного `~/.gemini/config/config.json`).
  - `rules/AGENTS.md` (`always_on`) — компактная конституция (~5.8 КБ) с ориентацией на результат и адаптивный выбор инструментов.
  - `rules/high-risk-verification.md` (`glob`) — инварианты и контур проверки критических компонентов.
  - `rules/multi-agent-routing.md` (`model_decision`) — маршрутизация моделей, Swarm 2.0 и нативный браузер.
  - `rules/deep-audit.md` (`manual`) — чеклист архитектурного аудита.
- Доменные профили инструментов поставляются из `templates/rules/` в глобальные модульные правила `~/.gemini/config/rules/route-*.md` (`model_decision`) и `frontend-ui-files.md` (`glob`).
- `~/.gemini/config/rules/uiux-design.md` — контекстное правило фронтенда (`trigger: model_decision`, с сохранением заголовка-маркера `# Frontend UI/UX & Live Browser Verification Rules`), связывающее ведущий дизайн-скилл `impeccable`, `shadcn` (через `code-mode` или CLI `-c <app-dir>`), `uiux-and-browser-qa`, `modern-web-guidance`, `mobbin` и read-only `visual-qa-reviewer`.
- `~/.gemini/carbon-stack/` — изолированное хранилище runtime-состояния (`state/gate`, `state/continuity`, `state/memory`, `state/chips`, `state/logs`) и резервных копий установщика (`backups/`).

## 2. Актуальная маршрутизация моделей и пропорциональность гейта

В Antigravity 2.0 повседневную разработку ведёт нативный **Orchestrator** (`Orchestrator (Neon)` / `Orchestrator (Carbon)`, автоматически сочетающий планировщик `Gemini 4 Neon`/`Carbon` с исполнителем `Gemini Helium`/`Neon`) или прямой **`Gemini 4 Neon`** (`low..xhigh`). Для сложной архитектуры, гонок и фиксов по ревью Codex используется прямой **`Gemini 4 Neon (High/XHigh)`** или **`Gemini 4 Carbon (High)`**. Быстрые задачи, разведку, переводы и браузер закрывает **`Gemini Helium`** (`low..xhigh`). Legacy `Flash` запрещён хуком `safety_guards.rs`.

1. **Пропорциональный риск:** `LOW` (доки/тесты/статические файлы — детерминированная проверка, без simplify/ревью), `STANDARD` (локальные проверки + 1× `simplify-reviewer`, обратимо настраиваемый через `.agents/carbon-gate.json` `require_simplify_on_standard` или `CARBON_STANDARD_SIMPLIFY=off`), `HIGH`/`XHIGH` (тесты + обязательный 3-линзовый `simplify` ДО ревью + независимый Codex).
2. **Simplify (`plugin/agents/simplify-*.md` через `swarm`):** `claude-sonnet-5-5-high` → `gemini-4-neon-xhigh` → `gemini-helium-xhigh` (каузальный фоллбэк только после подтверждённого сбоя/0% квоты; канонические префиксы `simplify-reviewer*`, `simplify-{reuse,quality,efficiency}*` принимают суффиксы вроде `-2`, `-r1`, `-ci`). `PreToolUse` инжектирует фиксированные промпты через `overwrite`; воркеры обязательно закрываются через `swarm kill`.
3. **Внешнее независимое ревью (`carbon-stack codex-lane review`):** `HIGH` → `gpt-6.2-sol` (`medium`), `XHIGH` → `gpt-6.3-astra` (`ultra`). Контур: `1..4` раунда в одной сессии (`VERDICT: APPROVED` закрывает сразу) → `Round 4: ESCALATE` → 1 исследование → `<= 2` `--closure` (`READY` → `verified`/`pr-ready`); при блокировке гейта или исчерпании раундов/проходов — 5-шаговый цикл восстановления (доки/GitHub/веб-исследование → точечный фикс или чистая переработка → скоупный QA/UX и свежий `simplify` → `--fresh-cycle` в свежей сессии с нулевой памятью прошлых раундов). `[gate] draft-blocked` допустим только при подтверждённом объективном внешнем блокере (`review_unavailable`, `simplify_unavailable` или `EXTERNAL_BLOCKER:` от независимого ревьюера). Анти-переусложнение оформляется через `codex-lane dispose` (`ANTI-BOOMERANG LEDGER`).
4. **Внутренняя эскалация ревью (только при сбое/лимите Codex):** `claude-opus-5-5-high` → `gemini-4-neon-xhigh` (`HIGH`) / `gemini-4-carbon-high` (`XHIGH`).

## 3. Поток событий Lifecycle Hooks (`hooks.json` -> `carbon-stack hook`)

| Событие Antigravity | Подключённые модули (`rust/src/`) | Контракт и гарантии |
|---|---|---|
| `SessionStart` | `continuity_hook.rs`, `installer.rs` | Регистрация сессии, предупреждение `tree_locks` при общем `git_root`, краткий дайджест handoff при `resume`/`compact` |
| `PreInvocation` | `continuity_hook.rs`, `chip_hooks.rs`, `cwg_pre_invocation.rs` | Детекция коррекций (без ложных срабатываний на `SYSTEM_MESSAGE` wakeups) и компакции, уведомления по чипам и 1-строчный статус открытого гейта |
| `PreToolUse` | `safety_guards.rs`, `comment_density_guard.rs`, `continuity_hook.rs`, `cwg_mark.rs` | Блокировка голого `git worktree remove`, разрушительного сброса грязного дерева, `git push --force`/`-f` в `main`/`master`, legacy `Flash`; инжекция фиксированных промптов `simplify`; мягкий контроль комментариев-нарративов; Loop Guard; снимок дерева перед shell-командами |
| `PostToolUse` | `cwg_mark.rs` | Классификатор shell-команд, фиксация прогонов проверок (`checks/*.jsonl`), измерение реальной дельты снимков (включая `gitdir:` для вложенных репо), SHA-256 `content_marks` |
| `Stop` | `continuity_hook.rs`, `chip_hooks.rs`, `cwg_stop.rs` | Output Lint, проверка дочерних чипов, доказательная проверка Code Work Gate (`checks`, `simplify`, `codex-lane` rollout / swarm verdict, свежесть `content_marks`) |

## 4. Происхождение доказательств и реальные границы безопасности

- **Zero Self-Attestation:** `cwg_stop.rs` проверяет фактические `checks/*.jsonl`, rollout-логи `~/.codex/sessions/**/rollout-*.jsonl` (с привязкой к `REVIEW_ID`, модели и effort), системные файлы роя `.system_generated/swarm/` и SHA-256 байтов в `content_marks`.
- **Fail-open граница хуков (важно для модели угроз):** `hook_dispatch.rs` перехватывает ошибки stdin/JSON и неожиданные паники (`catch_unwind` с записью в `hook-errors.jsonl`) и возвращает безопасный default, а сам хост Antigravity при сбое/таймауте/повреждении `hooks.json` также может пропускать вызовы (fail-open). Поэтому **хуки `PreToolUse` — это инженерная страховка, но не единственная граница безопасности**. Реальная изоляция обеспечивается комбинацией:
  1. Нативной OS-песочницы Antigravity (`enableTerminalSandbox`, Windows AppContainer) и правил `permissions.deny`.
  2. Строгой изоляции секретов и RO-политик в `mcp_env_exec.py` (`SAFE_BASE_ENV_KEYS` allowlist, `~/.gemini/secrets/mcp-gate.env`, fail-closed валидация `k8s-mcp.toml`, `ssh-mcp-ro.toml`, `dbhub-pg.toml`, `--disable-write`, `READ_ONLY=true`).
  3. Ограниченных токенов и прав на стороне целевых систем (GitLab, Jira, Proxmox, Zabbix, БД).
- **Память:** межмодельная `nlm-memory` (общая для Gemini / Claude / Codex, фоновая синхронизация раз в 15 минут) + локальное SQLite FTS5 зеркало и сканер секретов `carbon-stack carbon-memory`.
- **Миграция локов `v1 <-> v2`:** двухфазная под `_inst_mutex` и `.v2_alive.lease` (`LOCK_EX`), гарантирующая безопасную установку и откат через `carbon-stack install --rollback`.
