---
trigger: model_decision
description: "Visual UI/UX design, landing pages, art direction, redesign, UI motion or animations, design critique, or browser visual audit."
---

# Frontend UI/UX & Live Browser Verification Rules

Подключается **только** для задач создания или редизайна интерфейсов, лендингов, UI-моушна, дизайн-критики и визуального аудита.

1. **Арт-дирекшен без AI-slop:** активируйте единственный ведущий дизайн-скилл `impeccable` (палитра, типографика, тезис композиции, сигнатурный элемент, режимы `bolder`, `distill`, `critique`, `polish`, `harden`, `animate`, `delight`). Для реальных UX-паттернов обращайтесь к `mobbin` MCP (`search_screens`, `search_flows`, `search_sections`).
2. **Компоненты, веб-API и стек:**
   - В проектах с `components.json` в корне рабочего каталога запрашивайте компоненты через `shadcn` внутри `code-mode` (`search_tools` → `execute_code`) + скилл `shadcn-ui`. Если `components.json` лежит во вложенном приложении монорепозитория (например, `apps/web`), используйте CLI `npx.cmd -y shadcn@latest <search|view|add> -c <app-dir>` (или локальный `.agents/mcp_config.json`).
   - Для диалогов, поповеров, форм, scroll-driven animations и View Transitions проверяйте актуальные паттерны через `modern-web-guidance` CLI (`$null | npx.cmd -y modern-web-guidance@1.0.3 search "<query>"`).
   - Стековые скиллы подключайте строго по факту проекта (`vercel-react-best-practices`, `figma` только при переданной ссылке Figma, `flutter` для Flutter/Dart, `tilda-sites` для Tilda).
3. **Запуск и захват экранов:**
   - **Web / Flutter Web:** поднимите локальный dev-сервер (`IsDaemon: true`), откройте приложение в `chrome-devtools` MCP (`new_page` / `navigate_page`), снимите скриншоты на десктопе **`1440×900`** и мобилке **`390×844`** (`resize_page` → `take_screenshot`), проверьте `list_console_messages` и `list_network_requests` (0 ошибок), а также состояния `loading`, `empty`, `populated`, `error` и light/dark.
   - **Native Flutter (Android/iOS):** запустите приложение на эмуляторе/симуляторе через плагин `flutter` (`dart-mcp-server`), снимайте скриншоты экрана эмулятора через `adb exec-out screencap -p` (или средства симулятора) и проверяйте логи Flutter — без `chrome-devtools`.
4. **Самокритика и полировка по дефектам:** откройте снятые скриншоты через `read_file`, проверьте типографику, визуальный ритм, контраст (WCAG AA), отступы, переполнение и композицию; если есть дефекты — исправьте их и переснимите затронутые состояния (без искусственных повторных итераций, если рендер уже чистый).
5. **Независимая приёмка и автотесты:** технический чеклист — в `uiux-and-browser-qa`. Для крупных или публичных экранов передайте реальные скриншоты (и при необходимости `odiff`) read-only субагенту `visual-qa-reviewer` до `VISUAL_REVIEW_VERDICT: APPROVED`. Для воспроизводимых веб-E2E-тестов используйте `playwright` CLI.
