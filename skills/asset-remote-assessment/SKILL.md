---
name: asset-remote-assessment
description: "项目资产核查、本地脱敏网关与服务器远程只读核查工作流。当用户要求核查服务器配置、远程测评某台主机、查看资产测评状态/进度，或在对话内完成资产测评并纳入测评记录与整体报告时使用。"
license: "Internal assessment workflow"
---

# 资产核查与服务器远程只读核查（衡鉴合规测评智能体）

## 适用场景
- 用户在项目的“资产核查”页面或项目工作台维护了服务器资产，要求对服务器做远程核查/远程测评/配置检查；
- 用户在资产核查页面或项目工作台点击“开始核查 / 核查所选”：Linux 资产打开 AI 对话发起远程核查；Windows 资产打开本地只读采集弹窗（默认 RDP 3389）；
- 用户询问某台或多台服务器的测评状态（未测评/测评中/符合/部分符合/不符合/测评异常）、历史核查结果或当前进度；
- 用户希望把服务器实测结果作为证据，生成测评记录与整体报告。

## 核心原则
1. **凭据只在服务端资产台账配置**：严禁在对话中询问或接收用户的服务器密码、私钥、私钥口令或令牌；也不要在回复、测评记录、报告或证据中输出这些内容。需要调整凭据或连接信息时，引导用户到“资产核查”页面或项目工作台编辑资产并做连通性测试。
2. **本地脱敏网关别名**：资产的真实主机地址、登录用户名与凭据在本地网关中分别映射为 `host-xxx`、`user-xxx`、`cred-xxx` 别名。`list_assets` 返回的 `host` / `username` / `credential_ref` 都是别名（`masked=true` 表示已别名化），`run_asset_assessment` 接受 `asset_id` 或别名，服务端在本地解析为真实资产：Linux 执行 SSH 核查，Windows 返回本地采集指引。不要要求用户提供真实地址或凭据，也不要尝试还原别名。
3. **只读白名单检查**：核查只使用系统内置的只读检查项，默认执行操作系统全部检查项（Linux 约 26 项、Windows 约 21 项），覆盖身份鉴别、访问控制、安全审计、入侵防范、恶意代码防范、可信验证、数据保密性、数据备份恢复、剩余信息保护，以及数据库（MySQL/MariaDB、PostgreSQL、Redis、MongoDB、SQL Server 等）和 Web 中间件（Nginx/Apache/Tomcat/IIS）配置检测；不执行任意自定义命令，不做任何写操作或服务重启。Linux 服务器按资产端口（默认 22）通过 SSH 执行只读命令；Windows 服务器默认端口 3389（RDP），通过 Windows 本地采集脚本核查；数据库资产（asset_type=database，db_type=mysql/postgresql/redis/mongodb）由服务端直连数据库执行只读核查（默认端口 3306/5432/6379/27017），无需 SSH。
4. **脱敏规则与项目策略**：系统在“系统设置 → 脱敏网关”提供全局开关与规则目录（`private_key` / `credentials` / `url_credentials` / `bearer_jwt` / `id_card` / `mobile` / `bank_card` / `ip_address`），项目可覆盖为继承 / 开启 / 关闭并选择自定义规则子集。工具结果、证据片段与远程核查输出会按当前有效策略脱敏；不得尝试还原或索要脱敏前的值。关闭策略时保留原始输出，但凭据仍不会离开服务端。
5. **结果自动入库**：每次远程核查会保存一条核查记录，并把脱敏后的 Markdown 证据文档（source=`remote_check`，关联资产与项目，主机/用户名为网关别名）写入材料库、加入项目材料；后续可直接检索引用。
6. **结论口径**：存在“不符合”检查项 → 不符合；仅存在“警告”或“执行异常” → 部分符合；全部通过（含信息项）→ 符合；连接失败/认证失败/超时/用户停止 → 测评异常（用户停止时任务状态为已取消）。

## 对话与图谱流程
- Linux 资产测评在对话中完成：点击开始核查后会话已绑定项目（单台资产时绑定 `asset_id`），系统上下文只包含资产名称、ID 与状态，不包含真实主机地址/用户名/凭据；Windows 资产点击开始核查后完成本地只读采集并上传结果。
- 对话内嵌动态测评图谱（`/api/sessions/{id}/graph?mode=asset|indicator`），跟随会话项目/资产刷新：资产模式为项目 → 资产 → 检查项，指标模式为项目 → 类别 → 指标；没有独立图谱页面，也不需要项目选择器。
- 同步 `run_asset_assessment` 执行期间，资产核查状态、系统上下文与图谱会实时显示“测评中”、当前检查项与活动节点；用户点击停止时，请求应快速取消并以“已取消（用户停止）”记录。
- 工具调用与脱敏事件自动写入审计（系统设置 → 审计统计），包括来源 `llm_request`、`tool:<工具名>`、`evidence_prompt`、`remote_check`；回答合规留痕类问题时说明入口，不要编造统计数字。

## 按专项加载技能
- 数据库安全专项：加载 `database-security-assessment`（配合 `mcp__database__*` 工具）
- 中间件安全专项：加载 `middleware-security-assessment`
- 云/容器/Kubernetes：加载 `cloud-security-assessment`
- 漏洞/基线扫描结果：加载 `vulnerability-baseline-analysis`
- 测评方案与准备：加载 `assessment-preparation`
- 现场访谈与取证：加载 `onsite-assessment`
- 整改复测：加载 `rectification-retest`
- 质量复核：加载 `assessment-qa-review`

## 工作步骤

1. **确认项目与资产**
   - 使用当前会话绑定的 `project_id` 与 `asset_id`（如有）；需要列出时调用 `list_projects` / `list_assets(project_id)` 查看资产清单、网关别名与状态统计。
   - 若项目暂无资产：提示用户到“资产核查 / 项目工作台”添加服务器（地址、端口、操作系统、用户名与密码/私钥），并可先用“连通性测试”验证，不要臆造远程结果。
   - 数据库资产：在资产中添加时选择资产类型“数据库”和数据库类型（MySQL/MariaDB、PostgreSQL、Redis、MongoDB），填写主机、端口、账号与密码；点击“开始核查”后直接连接数据库执行只读检查，不需要 SSH 或脚本。
   - Windows 服务器资产默认端口 3389（RDP）。在资产核查/项目工作台点击 Windows 资产的“开始核查”会打开本地采集弹窗：下载 `windows-check-collector.ps1`，通过 RDP 登录目标机以管理员 PowerShell 运行，然后上传生成的 `windows-check-result.json`；系统会生成核查记录、结论和证据。
   - 如果会话未绑定项目，无法使用内嵌图谱或上传项目材料；应提示用户先在会话顶部选择项目。

2. **确认检查范围（可选）**
   - 调用 `get_asset_check_catalog(os)` 查看 Linux（默认）或 Windows 的只读检查项目录、风险等级与标准参考。
   - 用户未指定时执行该操作系统全部检查项；用户只关注某项（如 SSH、口令策略、防火墙）时通过 `check_ids` 限定。

3. **执行远程只读核查**
   - 调用 `run_asset_assessment(asset_id 或 alias, check_ids?)`（同步执行，结果会持久化并自动生成证据材料）。
   - 阅读返回内容：综合结论（符合/部分符合/不符合/测评异常）、统计（通过/警告/不符合/执行异常/信息）、各检查项状态与脱敏摘要、`evidence_doc_id`。
   - 若 Linux 资产返回连接失败/认证失败等“测评异常”：结合返回的 `error` 说明可能原因（主机不可达、端口错误、用户名/认证方式不匹配、私钥口令错误等），引导用户在资产核查中编辑资产并重新测试连接，不要索取凭据。用户明确发起核查时，不得因为历史失败或 last_error 未变化而拒绝调用 run_asset_assessment。
   - Windows 服务器资产调用 `run_asset_assessment` 会返回 `needs_local_collector` 本地采集指引（不通过 SSH 执行）。应引导用户在资产核查页面点击 Windows 资产“开始核查”，按弹窗下载脚本、通过 RDP 运行并上传结果文件。
   - 数据库资产调用 `run_asset_assessment` 会直接连接数据库执行 6-7 项只读检查（版本、账号口令、监听访问、传输加密、审计、权限等）；如连接失败，根据返回错误提示核对数据库类型、端口、账号密码、远程访问授权和网络可达性，不要索取凭据。
   - 内置 MCP 主机工具（`mcp__host__*`）可用于 Linux 主机分项只读检查：`list_host_assets`、`list_host_checks`、`test_host_connection`、`host_get_system_info`、`host_check_accounts` / `host_check_access` / `host_check_network` / `host_check_audit` / `host_check_intrusion` / `host_check_malware` / `host_check_trusted` / `host_check_data_protection` / `host_check_backup` / `host_check_database` / `host_check_middleware` / `host_check_ports` / `host_check_security`。MCP 主机工具不返回凭据、不保存记录；需要持久化核查记录与证据时再调用 `run_asset_assessment`。内置系统 MCP 工具（`mcp__system__*`）可查询系统总览、资产台账、最近核查与项目覆盖率。
   - 数据库监测与分项排查优先使用内置 MCP 工具（`mcp__database__*`）：`list_database_assets` 获取数据库资产 ID，`list_database_checks` 查看检查项，`test_database_connection` 测试连接，`get_database_info` 查看版本/数据库列表/脱敏配置，`check_database_accounts` / `check_database_privileges` / `check_database_network` / `check_database_encryption` / `check_database_audit` / `check_database_security` 执行分项只读检查。MCP 工具不返回凭据、不自动保存记录；需要持久化核查记录与证据时再调用 `run_asset_assessment`。
   - 若返回已取消：说明任务已按用户停止中止，可稍后重新发起。

4. **复核与引用远程证据**
   - 用 `list_asset_runs` / `get_asset_run(run_id)` 查看历史或完整结果；`get_asset_run` 中 `asset_host` 为网关别名，历史原始输出会再次经过网关与规则脱敏。
   - 远程证据已加入项目材料（随项目绑定），可用 `search_evidence` / `get_evidence_document` 引用 `source=remote_check` 的文档（名称形如“远程核查证据 - 资产名”）。
   - 对需要人工确认的项目（如未检测到磁盘加密、补丁状态、免密 sudo 必要性、遗留监听端口）明确标注建议人工核实或补充材料。

5. **生成测评记录与整体报告**
   - 使用 `generate_standard_records`（可配合 `only_missing=true` 补齐）或 `generate_assessment_record`，基于项目材料（包含远程核查证据）按标准指标生成记录；项目已绑定标准与会话项目时无需手工填写 `project_id`。证据片段的脱敏受项目/全局策略控制，并记录 `evidence_prompt` 审计事件。
   - 汇总本次远程核查发现：资产状态、不符合项与风险、警告项、执行异常、需补充材料与整改建议。
   - 记录基本齐全后调用 `generate_project_report` 生成整体报告，并提示查看/下载位置。

6. **进度与图谱（按需）**
   - 进度可通过资产核查页面状态、`list_assets`（`running`/`progress`/`current_check`/`last_error`）、`list_asset_runs` 或会话内嵌动态图谱说明；不要编造图中不存在的节点或状态，也不要输出内部接口细节。
   - 资产模式：项目 → 资产 → 检查项（pending/running/pass/warn/fail/error/info）；指标模式：项目 → 控制域/类别 → 指标（符合/部分符合/不符合/不适用/未评估）。

## 输出建议
- 远程核查完成后汇报：资产名称、核查项总数、通过/警告/不符合/执行异常数量、综合结论与风险等级、主要不符合与警告项（含标准参考）、证据文档 ID、后续生成记录/报告的建议。不要输出真实主机地址、登录用户名或任何凭据。
- 若用户仅要求核查而未要求写记录：完成核查与摘要即可，不必强制批量生成记录，但应说明远程证据已入库可供后续使用。
- 涉及脱敏开关、规则或项目策略的问题时，引导用户前往“系统设置 → 脱敏网关”或项目设置的脱敏策略。
