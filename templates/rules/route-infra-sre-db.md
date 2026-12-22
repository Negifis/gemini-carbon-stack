---
trigger: model_decision
description: "Infrastructure diagnostics, Kubernetes, Nomad, Proxmox, Grafana, Zabbix, SSH, SQL databases (MSSQL, Postgres, DuckDB), or security/API CLI testing."
---

# Infrastructure, SRE, Databases & AppSec Routing

Начинайте строго с read-only диагностики (`infra-sre-ops`); любые мутации в живых системах или базах — только после явного подтверждения пользователя (с фиксацией цели и способа отката).

1. **Stateful RO-коннекторы через `code-mode` (`search_tools` → `execute_code`):**
   - Кластеры и джобы: `kubernetes`, `nomad`, `proxmox`.
   - Наблюдаемость и логи: `grafana`, `zabbix`.
   - Удалённые хосты: `ssh` (read-only профиль).
   - Базы и аналитика: `mssql`, `duckdb` (`postgres` — on-demand при необходимости).
2. **Stateless CLI для безопасности и API:** `trivy`, `semgrep` (`mcp_env_exec.py --semgrep-scan`), `hurl`, `schemathesis`, `newman`, `nomad` CLI.
3. **Компактизация крупных выводов:** фильтруйте массивы в `execute_code` или сохраняйте точный exit code (`$rc = $LASTEXITCODE`) при использовании `tokenade filter`.
