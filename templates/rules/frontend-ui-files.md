---
trigger: glob
globs: "**/*.tsx, **/*.jsx, **/*.css, **/*.scss, **/*.vue, **/*.svelte, **/*.html"
---

# UI File Standards (Lightweight Context Guard)

Лёгкие стандарты качества при редактировании UI-файлов (без принудительного полного браузерного цикла на мелких правках логики или багфиксах):

- Переиспользуйте проектные дизайн-токены и существующие компоненты; избегайте шаблонного AI-вида и захардкоженных цветов.
- Для нестандартных HTML/CSS/Web API (диалоги, поповеры, формы, anchor positioning, container queries, scroll-driven animations) сверяйтесь с `modern-web-guidance` CLI.
- При наличии `components.json` в корне подключайте `shadcn` через `code-mode` + скилл `shadcn-ui`; если `components.json` во вложенном каталоге монорепозитория (`apps/web`), используйте `npx.cmd -y shadcn@latest <search|view|add> -c <app-dir>`. Для React/Next.js держите паттерны `vercel-react-best-practices`.
- При заметной визуальной или вёрсточной правке сделайте быструю проверку рендера и консоли через `chrome-devtools` MCP. Если задача — новый экран, лендинг, редизайн, сложный моушн или визуальный аудит, выполняйте полный автономный цикл из `uiux-design.md`.
