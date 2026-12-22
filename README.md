# Gemini Carbon Engineering Stack

Native-first инженерная операционная система для **Google Antigravity 2.0** (`agy` CLI 1.5+, Antigravity App, нативный Rust-бинарник `carbon-stack`).

Главный принцип: модель отвечает за мышление, Antigravity — за оркестрацию, инструменты — за факты, детерминированные хуки — за инженерные гарантии, независимое ревью Codex — за контроль качества.

## Структура репозитория

- `rust/` — нативный Rust-крейт `carbon-stack` (единый бинарник хуков, CLI-инструментов, установщика `carbon-stack install` и тестов `cargo test`).
- `install.sh` — кроссплатформенная обёртка (`--with-toolchains`), собирающая `carbon-stack` и вызывающая `carbon-stack install` (с отключением автообновления `tokenade` для защиты `GEMINI.md`).
- `templates/` и `.env.example` — обезличенные шаблоны конфигурации:
  - `templates/mcp_config.json` — закреплённый `serena@v2.1.0` (8 RO-тулов) и удалённый Streamable HTTP `context7`.
  - `templates/antigravity-cli-settings.json` — конфигурация `agy` CLI с маршрутизацией на `Orchestrator (Neon)` и `"useG1Credits": false`.
  - `templates/GEMINI.md` — компактный глобальный контекст (`~1.1 KB`, без авто-scaffold).
  - `templates/rules/` — модульные глобальные правила авто-маршрутизации (`frontend-ui-files.md` `glob` и 4 доменных `route-*.md` `model_decision`).
- `plugin/` — нативный плагин-бандл Antigravity (`gemini-carbon-stack`):
  - `plugin.json`, `hooks.json` — манифест плагина и 5 групп runtime-хуков (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop`).
  - `bin/carbon-stack.exe` — релизный Rust-бинарник гейта (`cwg_*`), независимого ревью (`codex-lane`), `continuity`, защитных хуков (`safety_guards`, `comment_density_guard`), локальной FTS5-памяти (`carbon-memory`), `chip-handoff`, `worktree-guard`, `stack-doctor` и установщика (`install`).
  - `tools/` — `file-holders.ps1` и `vectorize.mjs`.
  - `rules/` — компактная конституция `AGENTS.md` и селективные правила (`high-risk-verification.md` `glob`, `multi-agent-routing.md` `model_decision`, `deep-audit.md` `manual`).
  - `agents/` — `8` профильных субагентов (`adversarial-reviewer`, `adversarial-reviewer-xhigh`, `simplify-reviewer`, `simplify-reuse-reviewer`, `simplify-quality-reviewer`, `simplify-efficiency-reviewer`, `code-explorer`, `translator`).
  - `skills/` — `23` прогрессивных навыка и slash-команды (холодные ручные утилиты отмечены `disable-model-invocation: true`).
- `rules/uiux-design.md` — контекстное правило фронтенда (`trigger: model_decision`).

## Маршрутизация моделей и Code Work Gate

- **Разведка, срезы и правки CWG:** `Gemini Helium (High/Medium)`. `Neon (High)` планирует, `Carbon (High)` разбирает одну сложную развилку.
- **Связная работа:** нативный `Orchestrator` в основном потоке. Воркерам задавайте Helium, перед массовым запуском переключайте родителя с Neon XHigh. Детали в `swarm-orchestration`.
- **Code Work Gate (`PERSISTENT`):**
  - `LOW`: детерминированная проверка без simplify и ревью.
  - `STANDARD`: целевые тесты + 1× `simplify-reviewer` через `swarm` (`claude-sonnet-5-5-high` → `gemini-4-neon-xhigh` → `gemini-helium-xhigh`; обратимо настраивается через `.agents/carbon-gate.json` `require_simplify_on_standard` или `CARBON_STANDARD_SIMPLIFY=off`).
  - `HIGH` / `XHIGH`: тесты → обязательный 1× 3-линзовый `simplify` ДО ревью → независимое ревью `carbon-stack codex-lane review` (`HIGH`: `gpt-6.2-sol / medium`, `XHIGH`: `gpt-6.3-astra / ultra`; `1..4` раунда, `APPROVED` закрывает сразу; `Round 4: ESCALATE` → 1 исследование → `<= 2` `--closure` → `verified` / `pr-ready`; при блокировке/исчерпании — 5-шаговый цикл восстановления и `--fresh-cycle` в свежей сессии без памяти прошлых раундов; `[gate] draft-blocked` допустим только при подтверждённом объективном внешнем блокере: `review_unavailable`, `simplify_unavailable` или `EXTERNAL_BLOCKER:` от независимого ревьюера).
- **Защита дерева и веток:** `safety_guards` блокирует разрушительные сбросы грязного дерева, голый `git worktree remove` (`carbon-stack worktree-guard`) и `git push --force`/`-f` в `main`/`master`; `Swarm Wait Guard` + `Stall Watchdog` предотвращают бесконечное ожидание воркеров.

## Быстрый старт и эксплуатация

```powershell
# Предпросмотр установки без записи на диск
.\plugin\bin\carbon-stack.exe install --dry-run

# Установка (идемпотентно, с бэкапом и ротацией до 10 копий)
.\plugin\bin\carbon-stack.exe install

# Первичное развёртывание модульных маршрутов (только отсутствующие; существующие пользовательские правила не перезаписываются)
New-Item -ItemType Directory -Force -Path "$HOME\.gemini\config\rules" | Out-Null
Get-ChildItem .\templates\rules\*.md | ForEach-Object { $dst = Join-Path "$HOME\.gemini\config\rules" $_.Name; if (-not (Test-Path $dst)) { Copy-Item $_.FullName $dst } }

# Диагностика установленного стека и MCP-конфигов
carbon-stack install --diagnose
carbon-stack stack-doctor --json

# Откат к предыдущему состоянию
carbon-stack install --rollback latest

# Запуск всех Rust-тестов
cargo +stable-x86_64-pc-windows-gnu test --manifest-path rust/Cargo.toml --offline -- --test-threads=1
```
