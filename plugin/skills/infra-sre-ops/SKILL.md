---
name: infra-sre-ops
description: "Read-only-first diagnostics for Proxmox, K8s, Nomad, Docker, Zabbix, Grafana, DBs, SSH, plus Trivy/Semgrep CLI AppSec."
---

# Infrastructure, DevOps, AppSec & SRE Diagnostics Playbook

Единый протокол диагностики инцидентов, аудита безопасности и анализа ресурсов инфраструктуры.

## 1. Железный инвариант безопасности

- **Все инфраструктурные и БД-MCP настроены в Read-Only по умолчанию** через `mcp_env_exec.py` (`k8s-mcp.toml`, `ssh-mcp-ro.toml`, `dbhub-pg.toml`, `--disable-write`, `READ_ONLY=true`) и `mcp-gate.env`.
- Диагностику, сбор логов, метрик, сканы безопасности и dry-run планы (`EXPLAIN`, `plan_job`, `nomad job validate`) выполняйте автономно.
- **Любые мутации** (рестарт/удаление VM/LXC/подов/джобов, DDL/DML в БД, правка firewall/ACL/Zabbix/Nomad, изменения на серверах) выполняйте **только после явного подтверждения пользователя**, показав точный план и риск.

## 2. Stateless AppSec / IaC / SCA (CLI-first — без фоновых MCP)

`trivy` и `semgrep` переведены на прямые CLI-вызовы (0 фоновой RAM, точные exit codes и воспроизводимый JSON):

- **Trivy CLI (`trivy`, v0.76+):**
  - Зависимости и секреты в репозитории: `$null | trivy fs --format json --severity HIGH,CRITICAL --exit-code 0 <path>` (передайте `--exit-code 1` в CI-гейте для провала на находках; для краткого отчёта `--format table`).
  - Ошибки IaC (Dockerfile, K8s, Terraform, Nomad/HCL): `$null | trivy config --format json --severity HIGH,CRITICAL <path>`.
  - Образы контейнеров: `$null | trivy image --format json --severity HIGH,CRITICAL <image:tag>`.
  - Интерпретация: проверяйте `Results[].Vulnerabilities[]` (`FixedVersion`, `Severity`) и `Misconfigurations[]`; разделяйте подтверждённые CVE с фиксом от шума без исправления.
- **Semgrep CLI (каскад с изоляцией секретов через `mcp_env_exec.py`):**
  1. Основной (AppSec Pro / `--pro-intrafile`, JSON + exit code `0`=чисто, `1`=находки с `--error`, `2`=ошибка запуска):
     `$null | python -X utf8 C:/Users/in/.gemini/config/mcp-launchers/mcp_env_exec.py --semgrep-scan --pro-intrafile --config code --json --disable-version-check --quiet <files>`
  2. OSS fallback:
     `$null | uvx --from semgrep==1.187.0 semgrep --legacy scan --metrics=off --disable-version-check --config p/default --json --quiet <files>`
  3. Офлайн-правила:
     `$null | uvx --offline --from semgrep==1.187.0 semgrep scan --metrics=off --disable-version-check --config C:/Users/in/.gemini/config/semgrep/offline-guard.yaml --json --quiet <files>`
  - Интерпретация: проверяйте `results[]` (`check_id`, `path`, `start.line`, `extra.severity`) и обязательно проверяйте `errors[]` (непустые `errors` при exit code `0` означают неполный скан!).

## 3. Stateful Read-Only MCP по слоям инфраструктуры (`infra-ops`)

| Слой | Инструмент | Что диагностировать | Защита RO |
| :--- | :--- | :--- | :--- |
| **Nomad (Charon)** | `nomad` CLI + `nomad` MCP | `nomad job validate`; живые jobs, allocations, logs, nodes, `parse_job_hcl`, `plan_job` | `NOMAD_MCP_READ_ONLY=true`, `variables` закрыты |
| **Observability** | `grafana` MCP | Дашборды, PromQL, Loki LogQL, Alloy labels, алерты | `--disable-write --disable-admin` |
| **Kubernetes / k3s** | `kubernetes` MCP | Контексты (вкл. GitLab KAS), pods/events/logs, Helm, квоты | `k8s-mcp.toml` (`read_only`, `Secret` запрещён) |
| **Proxmox VE** | `proxmox` MCP (`TOOL_ROUTING=true`) | Ноды, VM, LXC, ZFS/thin-pool, RRD-метрики, бэкапы | `PROXMOX_READ_ONLY=true`, TLS verified |
| **Zabbix** | `zabbix` MCP | Проблемы, триггеры, события, items, history/trends | `READ_ONLY=true` + RO whitelist |
| **PostgreSQL** | `postgres` MCP (`@bytebase/dbhub`, on-demand `disabled: true`) | `search_objects`, `execute_sql` (`EXPLAIN`, `pg_stat_statements`) | `dbhub-pg.toml` (`readonly = true`) |
| **MSSQL** | `mssql` MCP | Схемы, `mssql_performance_health`, `mssql_get_deadlocks`, индексы | `MSSQL_READ_ONLY=true`, TLS verified |
| **Серверы / Docker** | `ssh` MCP / `ssh` CLI | `systemd`, диски/память/сеть, `docker ps`/`logs`/`inspect`/`stats` | `ssh-mcp-ro.toml` (`role=viewer`, `readOnly=true`) |
| **Лог-аналитика** | `duckdb` MCP | SELECT-агрегация по выгруженным JSON/NDJSON/CSV/Parquet логам | `duckdb_ro_mcp.py` (strict SELECT-only) |

## 4. Алгоритм расследования инцидента

1. **Симптом → Метрики и алерты:** Zabbix / Grafana (PromQL + Loki) или системные логи по SSH.
2. **Оркестратор и рантайм:** Nomad allocations / K8s pods / Docker / Proxmox VM+RRD (CPU steal, OOM, ZFS/диск).
3. **Слой данных:** `postgres` (включить через `agy mcp enable postgres` при наличии `dbhub-pg.toml`) или `mssql` (`EXPLAIN`, deadlocks).
4. **Связь с кодом и деплоем:** недавние MR/pipelines через `gitlab` MCP / `glab` CLI и граф вызовов в `codebase-memory`.
5. Для длинных логов Docker/CI сохраняйте `$rc = $LASTEXITCODE` и фильтруйте через `tokenade filter "docker logs"` — полный сырой лог остаётся доступен.
