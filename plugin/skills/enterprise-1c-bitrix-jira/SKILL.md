---
name: enterprise-1c-bitrix-jira
description: "Bitrix24 REST/CRM, 1C/BSL (bsl-ls/v8std/1c-syntax-helper), Jira DC/JSM, and local Hurl/Schemathesis/Newman API CLI."
---

# Enterprise Integrations: Bitrix24, 1С/BSL, Jira DC & API CLI Testing

## 1. Bitrix24 (`enterprise`)

- **Документация (`b24-dev-mcp`):** `bitrix-search` → `bitrix-method-details` / `bitrix-event-details` / `bitrix-app-development-doc-details`. Не пишите сигнатуры REST-методов (`crm.*`, `imopenlines.*`, `imconnector.*`, `tasks.*`) по памяти.
- **Живой портал (`bitrix24` MCP):** локальный `C:\Users\in\mcp-servers\bitrix24-mcp` (`B24_DEFAULT_WEBHOOK` в `mcp-gate.env`), `enabledTools` ограничен 23 read-only методами. Перед любыми write-вызовами к продовому порталу запрашивайте подтверждение.

## 2. 1С:Предприятие / BSL (`1c-bsl`)

- **Статический анализ, типы и граф вызовов (`bsl-ls` MCP):** 10 read-only тулов (`analyze_file`, `call_hierarchy`, `definition`, `document_symbols`, `find_references`, `global_member_info`, `global_member_search`, `hover`, `type_at_position`, `type_info`).
  - Массовая CLI-проверка каталога модулей:
    `$null | & "C:\tools\bsl-language-server\bsl-language-server\bsl-language-server.exe" analyze -s <src_dir> -o <report_dir> -r json -q`
- **Стандарты и синтаксис:** `v8std` (`https://ai.v8std.ru/mcp`) и локальный `1c-syntax-helper` (`http://localhost:8000/mcp`).

## 3. Jira Software Data Center / JSM / Confluence (`enterprise`)

- Инстанс `https://jira.lemnos.ru` — self-hosted **Jira Data Center** (PAT) через `atlassian` MCP (`mcp-atlassian==0.24.7`, `READ_ONLY_MODE=true`, JSM-тулсеты `jira_service_desk`, `jira_forms`, `jira_metrics`). Для защиты клиентских тикетов используйте `JIRA_INTERNAL_ONLY_PROJECTS` в `mcp-gate.env`.

## 4. OpenAPI и локальное тестирование API (CLI-first)

- **Контрактный фаззинг OpenAPI:** `$null | schemathesis run <spec> --url http://localhost:<port>` (`schemathesis` v4.33+, выявляет 500-ки и дрейф схем; exit code `0`=pass, `1`=failures).
- **Повторяемые HTTP-сценарии с ассертами:** `$null | hurl --test --report-json <dir> <file.hurl>` (`hurl` v8.1+, текстовые сценарии в git, строгие exit codes).
- **Офлайн-прогон Postman-коллекций:** `$null | newman run <collection.json> -e <env.json> --reporters cli,json` (`newman` v6.2+, без облачного Postman MCP).
