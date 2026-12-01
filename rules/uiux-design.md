---
trigger: model_decision
description: "Auto-load ONLY for visual UI/UX, design, layout, styling, component rendering, design-system, or browser visual QA tasks."
---

# Frontend UI/UX & Live Browser Verification Rules

Подключается **только** для визуальных UI/UX-, дизайн-, layout/styling- и browser QA-задач.

1. **Дизайн-база и референсы:** используйте объединённый скилл `uiux-and-browser-qa` (токены, шкалы, композиция, a11y, адаптивность, UX-состояния) вместе с `frontend-design` (визуальный характер без шаблонного AI-вида), `modern-web-guidance` CLI (`npx.cmd -y modern-web-guidance@1.0.3 search/retrieve` для HTML/CSS/JS-паттернов) и `mobbin` MCP для реальных референсов. Стековые скиллы подключайте строго по проекту (`vercel-react-best-practices`, `shadcn-ui`, `figma`, `flutter`).
2. **Объективная живая приёмка:** откройте экран в реальном браузере (нативный `/browser`, `playwright` CLI для автотестов, `chrome-devtools` MCP для DevTools/LCP/a11y/heap, `odiff` для сверки скриншотов; для Flutter — эмулятор) и проверьте `empty`/`loading`/`error`, переполнение, клавиатуру/фокус, контраст, light/dark и mobile/desktop.
3. **Независимое визуальное ревью:** для нетривиальных визуальных изменений снимите реальные скриншоты затронутых состояний и передайте строго read-only `visual-qa-reviewer` до `VISUAL_REVIEW_VERDICT: APPROVED`.
