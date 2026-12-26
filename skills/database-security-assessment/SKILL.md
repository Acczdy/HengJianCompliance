---
name: database-security-assessment
description: "数据库安全专项评估流程。当用户要求核查数据库连接、账号口令、权限、监听地址、TLS加密、审计日志、备份或使用MCP数据库工具进行数据库监测时使用。"
license: "Internal assessment workflow"
---

# 数据库安全专项评估

## 适用场景
- 项目资产中存在 MySQL/MariaDB、PostgreSQL、Redis、MongoDB、SQL Server、Oracle 等数据库；
- 需要核查数据库身份鉴别、访问控制、安全审计、入侵防范、数据保密性、备份恢复；
- 需要调用内置数据库 MCP 工具或保存数据库核查记录与证据。

## 检查方法
1. **确认数据库资产**
   - 调用 `list_database_assets` 或 `mcp__system__list_all_assets` 确认数据库资产 ID、类型、端口和项目；
   - 若数据库仅作为主机上的服务存在，未见 `asset_type=database` 资产，提示用户登记数据库资产并提供服务端保存的连接信息；不要在对话中索要密码。
2. **连接与基础信息**
   - 调用 `mcp__database__test_database_connection` 测试连接和版本；
   - 调用 `mcp__database__get_database_info` 查看版本、数据库列表、脱敏安全设置和读取错误。
3. **分项安全检查**
   - 调用 `mcp__database__list_database_checks` 查看当前数据库类型支持的检查项；
   - 按需调用 `check_database_accounts`（空口令、远程 root、认证）、`check_database_privileges`（权限、文件导入导出、角色）、`check_database_network`（监听/bind/protected-mode）、`check_database_encryption`（TLS/SSL）、`check_database_audit`（日志/审计）或 `check_database_security`。
   - 支持直连的数据库：MySQL/MariaDB、PostgreSQL、Redis、MongoDB；SQL Server/Oracle 目前可结合 Windows/Linux 主机检查和材料核查。
4. **主机与中间件联动**
   - 数据库所在 Linux 主机可用 `mcp__host__host_check_database`、`host_check_network`、`host_check_audit`、`host_check_backup` 补充检查；
   - 检查数据库进程运行用户、配置文件权限、监听端口、备份任务和日志留存；区分数据库内部配置与主机文件配置。
5. **证据与记录**
   - MCP 分项工具结果不自动入库；如需正式核查记录和 `remote_check` 证据，调用 `run_asset_assessment`；
   - 将数据库检查结果映射到等保/数据安全指标：身份鉴别、访问控制、安全审计、入侵防范、数据保密性、备份恢复；对无证据项明确写“未见相关材料/未验证”。
   - 输出主要风险：弱口令/空口令、未授权访问、root 远程、默认端口暴露、TLS 缺失、审计未开启、权限过宽、备份不可恢复；给出可执行整改建议。

## 注意事项
- 只执行只读查询，不执行写 SQL、不修改账户/权限/配置；
- 不返回或记录真实密码、密钥、连接串；
- 连接失败先核对数据库类型、端口、账号权限、远程访问授权和网络可达性，不反复凭猜测尝试口令。
