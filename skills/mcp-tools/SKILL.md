---
name: mcp-tools
description: "内置 MCP 工具使用指南。当用户要求数据库连接测试与数据库安全监测、Linux 主机分项只读核查、系统总览/资产台账/项目覆盖率查询，或需要调用 mcp__database__、mcp__host__、mcp__system__ 工具时使用。"
license: "Internal assessment workflow"
---

# 内置 MCP 工具使用指南

## 服务概览
系统容器内置三组 stdio MCP 服务端，同一容器内的 MCP 客户端会将其工具注册为 `mcp__<server>__<tool>`：

- `mcp__system__*`：系统只读概览
  - `system_get_overview`：项目、资产、记录、报告、MCP 与技能数量
  - `list_all_assets`：按项目/资产类型列出资产汇总（不含主机地址、凭据）
  - `get_asset_summary`：单个资产测评状态、检查统计、上次失败原因
  - `list_recent_runs`：资产最近核查记录摘要
  - `get_project_coverage`：项目指标覆盖率与结论分布
- `mcp__host__*`：Linux 主机只读检查（SSH）
  - `list_host_assets`、`list_host_checks`、`test_host_connection`
  - `host_get_system_info`
  - `host_check_accounts`、`host_check_access`、`host_check_network`、`host_check_audit`、`host_check_intrusion`、`host_check_malware`、`host_check_trusted`、`host_check_data_protection`、`host_check_backup`、`host_check_database`、`host_check_middleware`、`host_check_ports`
  - `host_check_security`：按 groups 或 check_ids 执行综合只读检查
- `mcp__database__*`：数据库直连检查（MySQL/MariaDB、PostgreSQL、Redis、MongoDB）
  - `list_database_assets`、`list_database_checks`
  - `test_database_connection`：使用服务端保存凭据测试连接
  - `get_database_info`：版本、数据库列表、脱敏后的安全配置
  - `check_database_accounts`、`check_database_privileges`、`check_database_network`、`check_database_encryption`、`check_database_audit`
  - `check_database_security`：按 groups/check_ids 执行综合只读检查

## 使用原则
1. **只读、凭据不出服务端**：MCP 工具只执行内置只读查询，不返回密码、私钥、口令或真实凭据；不要在对话中索要凭据或要求用户粘贴敏感配置。
2. **先确认资产 ID**：先用 `list_all_assets`、`list_host_assets`、`list_database_assets` 确认 `asset_id` 和资产类型；数据库检查必须使用 `asset_type=database` 的资产 ID。
3. **Windows 主机边界**：`mcp__host__*` 面向 Linux 主机 SSH 检查；Windows 服务器使用 Windows 本地采集脚本流程，不要用 host MCP 反复尝试 SSH。
4. **分项检查与持久化分工**：`mcp__host__*` / `mcp__database__*` 的分项工具不保存核查记录；需要生成正式核查记录、结论和 `remote_check` 证据时，再调用内置 `run_asset_assessment`。
5. **如实汇报**：连接失败、权限不足、数据库无原生审计检查项等情况要如实说明原因和影响，不得编造检查结果。
6. **结果可复核**：汇报时包含资产名称/ID、数据库类型或操作系统、检查项状态、主要风险与整改建议；需要记录依据时引用已保存的核查记录ID。

## 典型流程
- 数据库监测：`list_database_assets` → `test_database_connection` → `get_database_info` → 按需 `check_database_accounts` / `privileges` / `network` / `encryption` / `audit` 或 `check_database_security` → 如需入库再 `run_asset_assessment`。
- Linux 主机核查：`list_host_assets` → `list_host_checks(os=linux)` → `host_check_security` 或分组工具 → 如需入库再 `run_asset_assessment`。
- 项目进度核对：`system_get_overview` / `get_project_coverage` / `list_recent_runs`。
