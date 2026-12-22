---
name: uiux-and-browser-qa
description: "Technical UI/UX quality gates and live browser/emulator QA: states, WCAG a11y, Chrome DevTools screenshots (1440px/390px), odiff, and visual-qa-reviewer."
---

# Technical UI/UX Quality Gates & Browser QA

Технический QA-ранбук для фронтенд- и UI-интерфейсов (без нагрузки на бэкенд/CLI/SQL/инфру). За дизайн-вкус, палитры, типографику, арт-дирекшен и анти-AI-slop отвечает ведущий скилл `impeccable`.

## 1. Технический минимум интерфейса

- **Веб-API и паттерны:** проверяйте современные HTML/CSS/DOM-механизмы через `modern-web-guidance` CLI (`$null | npx.cmd -y modern-web-guidance@1.0.3 search "<query>"` → `retrieve "<id>"`).
- **Доступность и адаптив:** WCAG AA (`>= 4.5:1` обычный текст, `>= 3:1` крупный текст и границы UI), видимый `:focus-visible`, возврат фокуса после закрытия модалок/меню, семантический HTML/WAI-ARIA, tap targets `>= 44×44px`, mobile-first без горизонтального скролла, `prefers-reduced-motion`, нулевой неожиданный CLS.
- **Обязательные состояния UI:** `loading`, `empty`, `populated` (длинные строки, переполнение, реальная локаль), `error` (понятное восстановление) — без заглушек.
- **Токены и стек:** переиспользуйте токены проекта; стековые скиллы подключайте по факту стека (`shadcn-ui` + `shadcn` в `code-mode` или CLI `-c <app-dir>` для монорепо, `vercel-react-best-practices`, `figma`, `flutter`). Полный чеклист веб-аудита — в `references/web-design-guidelines.md`.

## 2. Живая проверка экранов и сверка

1. **Web / Flutter Web:** соберите приложение и поднимите dev-сервер (`IsDaemon: true`), затем проведите живую проверку в `chrome-devtools` MCP (`new_page`, `resize_page` на `1440×900` и `390×844`, `take_screenshot`, `list_console_messages`, `list_network_requests`, `get_css_styles`, `lighthouse_audit`, `performance_start_trace`). Нативный субагент `browser` используйте для интерактивных внешних сайтов и сценариев с логином.
2. **Native Flutter (Android/iOS):** запустите сборку на эмуляторе/симуляторе через плагин `flutter` (`dart-mcp-server`), снимайте скриншоты экрана эмулятора через `adb exec-out screencap -p` (или средства симулятора) и проверяйте логи Flutter (без `chrome-devtools`).
3. **Самокритика и полировка:** обязательно просмотрите скриншоты через `read_file`; для новых/редизайн-экранов и заметных визуальных изменений выполните 1–2 итерации полировки (полный дизайн-цикл — в `uiux-design.md`).
4. **Воспроизводимые автотесты:** `playwright` CLI (`npx playwright test`, `toHaveScreenshot()`, `@axe-core/playwright`).
5. **Пиксельная сверка с макетом/эталоном:** `$null | odiff <ref.png> <actual.png> <diff.png>`.
6. **Независимое визуальное ревью:** для нетривиальных визуальных изменений передайте реальные скриншоты read-only субагенту `visual-qa-reviewer` до `VISUAL_REVIEW_VERDICT: APPROVED`.
