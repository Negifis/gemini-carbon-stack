---
trigger: model_decision
description: "Bitrix24 CRM/REST, amoCRM, Jira/Confluence (Atlassian), Tilda websites, or 1C:Enterprise and BSL code diagnostics."
---

# Enterprise CRM, Jira/Confluence, Tilda & 1C/BSL Routing

Вызывайте внешние коннекторы через `code-mode` (`search_tools` → `execute_code`); начинайте с read-only проверок, а запись в живые CRM/порталы выполняйте только при явном запросе и с идемпотентной дедупликацией.

1. **Bitrix24 и продажи Charon:** `bitrix24` (read-only) и `b24-dev-mcp` в `code-mode`; для воронки ЛЕМНОС и B2B-разведки — скилл `charon-sales-intelligence`, для общих контрактов B24 — `enterprise-1c-bitrix-jira`.
2. **amoCRM:** CLI-скилл `amo-crm-api`.
3. **Jira и Confluence:** `atlassian` через `code-mode` (RO по умолчанию) + `enterprise-1c-bitrix-jira`.
4. **1С / BSL:** `bsl-ls` (линтер и диагностика), `v8std` (стандарты v8std.ru), `1c-syntax-helper` (локальный `localhost:8000`) через `code-mode` + `bsl-language-server` CLI.
5. **Сайты Tilda:** скилл `tilda-sites` (редактор в `chrome-devtools` MCP, Zero Block, T123, без неявной публикации).
