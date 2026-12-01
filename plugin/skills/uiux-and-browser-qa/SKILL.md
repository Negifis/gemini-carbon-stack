---
name: uiux-and-browser-qa
description: "Core UI/UX design foundations (tokens, scales, critique, a11y, responsive), live browser/emulator QA, and visual-qa-reviewer."
---

# UI/UX Design Core & Live Visual Verification

Единый базовый дизайн- и QA-скилл для фронтенд- и UI-задач (0 нагрузки на бэкенд/CLI/SQL/инфру). Сохраняет творческую самостоятельность модели при опоре на дизайн-систему проекта и объективную визуальную приёмку.

## 1. Дизайн-фундамент и референсы

- **Веб-паттерны HTML/CSS/JS:** для диалогов, поповеров, таблиц, форм, dark mode, container queries, фокус-менеджмента и CWV проверяйте актуальные гайды через `modern-web-guidance` CLI:
  `$null | npx.cmd -y modern-web-guidance@1.0.3 search "<2-5 word query>"` → `retrieve "<id>"`.
- **Визуальный характер и референсы:** сочетайте `frontend-design` (цельная эстетика без шаблонного AI-вида) и `mobbin` MCP (`search_screens`, `search_flows`, `search_sections`) внутри токенов проекта.
- **Токены, шкалы и композиция (переиспользуйте токены проекта):**
  - *Цвет и контраст:* 3-уровневые токены (`primitive → semantic → component`), WCAG AA (`>= 4.5:1` обычный текст, `>= 3:1` крупный текст и UI-границы), поддержка light/dark без захардкоженных hex-литералов и цветовых ловушек без иконок/подписей.
  - *Типографика и ритм:* модульная шкала, `line-height` `1.45–1.6` для текста (`1.1–1.25` для заголовков), длина строки `55–75ch`, единая базовая сетка отступов (`4px`/`8px`) и чёткая визуальная иерархия.
  - *Адаптивность и a11y:* mobile-first (`375px` → `1280px+`) без горизонтального скролла, tap targets `>= 44×44px`, семантический HTML, видимый `:focus-visible`, возврат фокуса после закрытия модалок/меню, WAI-ARIA, `prefers-reduced-motion`, нулевой неожиданный CLS.
  - *Обязательные состояния UI:* `loading`, `empty`, `populated` (длинные строки, переполнение, реальная локаль), `error` (понятное восстановление) — без заглушек.
- **Стековые скиллы — строго по факту стека:** `vercel-react-best-practices` (React/Next.js), `shadcn-ui` (shadcn/ui), `figma` (макеты Figma), `flutter` (Flutter/Dart). Полный чеклист статического аудита веб-интерфейса — в `references/web-design-guidelines.md`.

## 2. 4-осевое ревью дизайна (Self-Check до приёмки)

Перед передачей на визуальное ревью проверьте экран по 4 осям: **Visual Hierarchy** (точка входа и сканируемость), **Composition** (баланс, воздух, группировка), **Typography** (масштаб, контраст, читаемость), **Brand & Token Consistency** (соответствие токенам, голосу и состояниям).

## 3. Объективная живая приёмка (Closed-Loop QA)

Сгенерированная вёрстка считается непроверенной до сборки, запуска и визуальной проверки:
1. Соберите приложение и поднимите локальный сервер (`IsDaemon: true`, если нужен dev-сервер; для Flutter — эмулятор).
2. Проведите живую проверку и снимите реальные скриншоты (`375px` mobile + `1280px+` desktop, light/dark):
   - **Интерактивный UI-проход:** нативный субагент `browser` (встроенный браузер Antigravity App с параллельными вкладками или `/browser` в CLI; проверяйте консоль, сеть и `BROWSER_HOST_FACTS`).
   - **DevTools / CWV / a11y / heap / CSS-каскад:** `chrome-devtools` MCP (`take_screenshot`, `get_css_styles`, `lighthouse_audit`, `performance_start_trace`, `take_heapsnapshot`).
   - **Воспроизводимые автотесты:** `playwright` CLI (`npx playwright test`, `toHaveScreenshot()`, `@axe-core/playwright`) — без фонового Playwright MCP.
   - **Сверка с макетом/эталоном:** `$null | odiff <ref.png> <actual.png> <diff.png>`.
3. Для нетривиальных визуальных изменений передайте реальные скриншоты (и при необходимости `odiff`/гайды) строго read-only субагенту **`visual-qa-reviewer`** до **`VISUAL_REVIEW_VERDICT: APPROVED`**.
