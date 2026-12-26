<p align="center">
  <img src="web/logo.svg" width="88" height="88" alt="衡鉴合规测评 Logo" />
</p>

# 衡鉴合规测评（HengJian Compliance）

> **v1.2.3**
> AI 驱动的合规测评智能体，面向网络安全等级保护（等保 2.0）、数据安全风险评估、个人信息保护、数据分类分级、密码应用、法律法规合规与数据出境场景。

[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](#)
[![License](https://img.shields.io/badge/License-Apache--2.0%20%2B%20MITNC--1.1-3DA639.svg)](LICENSE)
[![Port](https://img.shields.io/badge/Port-8092-2563EB)](#)

上传标准文件与被评估单位的制度、技术材料后，系统可自动完成指标抽取、证据检索、测评记录生成，并按可自定义模板汇总为整体测评报告；同时支持项目与资产台账、服务器 SSH 只读核查、本地脱敏网关、动态合规视图、多智能体与多用户权限管理。

---

## 界面预览

### 登录与《使用须知》

![登录与使用须知](docs/images/login.png)

### 仪表盘

![仪表盘](docs/images/dashboard.png)

### 智能对话与结构化结果

![智能对话](docs/images/chat.png)

### 动态合规视图与节点详情

![合规视图](docs/images/graph.png)

### 用户管理与模块权限编辑

![用户管理](docs/images/users.png)

---

## 核心能力

| 模块 | 能力 |
|---|---|
| **标准库** | 内置 9 个标准与法规指标包：等保三级、数据安全风险评估、数据分类分级、密码应用、个人信息保护、个人信息保护合规审计、数据安全法/网络数据安全管理条例、网络安全法/关基条例、数据出境安全评估；支持上传自定义标准并解析抽取指标 |
| **材料库** | 上传制度与技术材料，自动解析与检索，按项目绑定材料并关联证据 |
| **场景化工作台** | 首页提供等保测评、数据安全评估、其他合规评估入口；项目工作台按“范围与标准 → 材料与资产 → 证据与测评记录 → 报告与视图”四步引导完成测评 |
| **智能对话测评** | 多轮流式对话、工具调用、思考过程、后台运行与刷新续接；支持对话内上传材料、生成测评记录与报告 |
| **测评记录与报告** | 按指标生成结构化测评记录；支持自定义报告模板，汇总生成整体报告并导出 Markdown / HTML / Word（DOCX） |
| **资产台账与远程核查** | 管理服务器与数据库资产，支持 CSV/Excel 导入、SSH 只读检查、Windows 本地采集、MySQL/PostgreSQL/Redis/MongoDB 直连只读核查、实时进度与证据归档 |
| **本地脱敏网关** | 内置私钥、凭据、Token、身份证、手机号、银行卡、IP 等 8 类规则，支持编辑、删除与恢复内置规则，并支持新增自定义正则规则；AI 仅接触本地别名，执行时服务端解析真实值，审计统计展示具体替换前后内容 |
| **合规视图** | 指标进度与资产测评拓扑，支持实时进度、状态语义色、节点详情卡片、节点拖动定位、一键整理、缩放聚焦、宽度调整与全屏查看 |
| **多智能体与扩展** | 内置综合测评、等保测评、数据安全评估、法律法规合规、数据治理、报告编写、资产核查等 7 个智能体，以及 27 个内置 Skills；支持自定义智能体/技能与 MCP 服务 |
| **模型评测** | 内置 GM-Bench 国密 LLM 能力评测（C1–C6 共 300 题），支持选择模型、类别、题量上限与并发数，实时展示进度、分类均分和题目评分明细；题库来源 GM-Bench（Apache-2.0） |
| **多用户与权限** | 管理员 / 普通用户角色划分；可为普通用户逐项配置模块权限（智能对话、项目、资产、标准库、材料、记录、报告、智能体、技能、模型配置、脱敏网关、审计、MCP 等）；支持停用/启用、重置密码、修改本人密码；登录强制同意《使用须知》 |

---

## 快速开始

### Docker Compose 启动

```bash
git clone https://github.com/Acczdy/HengJianCompliance.git
cd HengJianCompliance

# 可选：首次启动时注入模型配置；也可启动后在页面中配置
cp .env.example .env
# 编辑 .env 填写模型信息，不要提交 .env

docker compose up -d --build
```

访问 <http://localhost:8092>。

- 首次访问：初始化管理员账号并阅读、同意《使用须知》后进入系统。
- 也可在启动前通过环境变量 `AUTH_USERNAME`、`AUTH_PASSWORD` 预置管理员账号。
- 数据保存在本地 `./data`，**请勿提交到版本库**。

### Docker 构建命令

项目使用根目录 `Dockerfile` 构建镜像：

```bash
# 方式一：Makefile
make docker-build
# 等价于：
docker build -f Dockerfile -t hengjian-compliance:1.2.3 -t hengjian-compliance:latest .

# 方式二：docker compose（通过 Dockerfile 构建）
docker compose build
docker compose up -d

# 方式三：构建并直接运行镜像
make docker-run
# 或：
docker run -d --name hengjian-compliance \
  -p 8092:8092 \
  -v "$(pwd)/data:/app/data" \
  -e TZ=Asia/Shanghai \
  hengjian-compliance:1.2.3
```

---

## 模型配置

可在页面“系统设置 → 模型配置”中添加模型服务，支持：

- OpenAI Chat Completions 兼容协议
- OpenAI Responses 协议
- Anthropic Messages 协议

支持主流上下文预设、最大输出、温度、保留最近消息数等参数自定义。模型密钥仅保存在本地配置中，不会上传或提交到仓库。

常用环境变量见 [`.env.example`](.env.example)：

| 变量 | 说明 |
|---|---|
| `PORT` | 服务端口，默认 `8092` |
| `DATA_DIR` | 本地数据目录 |
| `AUTH_USERNAME` / `AUTH_PASSWORD` | 首次启动预置管理员账号（可选） |
| `LLM_PROTOCOL` / `LLM_BASE_URL` / `LLM_API_KEY` / `LLM_MODEL` | 首次启动模型引导配置（可选） |
| `HENGJIAN_MASTER_KEY` | 可选：32 字节 Base64 主密钥，用于加密存储模型 API Key 与资产凭据（未设置时自动生成 `data/master.key`，权限 0600） |
| `HENGJIAN_SECURE_COOKIES` | 可选：设为 `true` 时登录 Cookie 仅通过 HTTPS 发送 |

---

## 使用流程

1. **选择场景**：在工作台选择“等保测评”“数据安全评估”或“其他合规评估”，系统自动绑定推荐标准并创建项目。
2. **按项目工作台推进**：第一步确认范围与标准；第二步上传制度/技术材料，等保场景导入服务器地址并完成连通性测试与远程只读核查；第三步一键生成并复核测评记录；第四步生成并导出整体报告。
3. **AI 助手（专家模式）**：需要继续追问、查看合规视图或做复杂分析时，可在项目工作台打开 AI 助手，项目与标准上下文会自动带入。
4. **复核整改**：结合审计统计、仪表盘和测评结论进行人工复核与整改跟踪。

---

## 账号与权限

- **管理员**：管理用户与角色、模型配置、脱敏网关、审计统计、标准库写入、MCP / Skills / 智能体 / 报告模板、系统设置与系统级删除。
- **普通用户**：使用仪表盘、智能对话、项目、资产台账、标准库查看、材料库、测评记录、报告与合规视图，并修改本人密码。
- 所有账号登录前必须勾选同意《使用须知》；管理员可在“用户管理”创建、停用、启用、重置密码或删除普通用户，并在编辑用户时逐项勾选普通用户可用的功能模块与系统管理权限。
- 菜单、页面、设置页签与操作按钮会根据账号权限自动隐藏；后端接口同步校验权限，未授权操作返回 403。
- 密码使用 PBKDF2-HMAC-SHA256 哈希存储；会话采用 HttpOnly Cookie；被停用账号的会话立即失效。

---

## 安全与使用限制

- 请勿将 `data/`、`.env`、模型密钥、账号凭据、资产凭据与测评数据提交到公开仓库。
- 远程核查仅对已获得合法授权的资产使用，仅执行只读检查；所有测评结论需由专业人员进行人工复核。
- 模型 API Key 与资产凭据使用 AES-256-GCM 加密后写入本地存储；旧版明文数据会在启动时自动迁移。请妥善保管 `data/master.key` 或 `HENGJIAN_MASTER_KEY`，丢失后将无法解密已有凭据。
- 登录接口启用失败次数限制（连续失败后临时锁定）；响应包含 CSP、X-Frame-Options、Referrer-Policy 等安全头；审计记录使用 SHA-256 哈希链并提供完整性校验；提示词中加入对上传材料提示词注入的防护规则。
- 本系统为本地部署工具，模型输出与测评结果仅供合规工作参考，不构成法律意见或正式认证结论。
- 标准原文参考 PDF 因版权原因不随仓库分发；内置指标包为整理的测评指标摘要。

---

## License

本项目采用 **Apache License 2.0**（见 [LICENSE](LICENSE)），并叠加 **MITNC-1.1（MIT + No Capture）附加条款**（见 [LICENSE-MITNC-1.1](LICENSE-MITNC-1.1)）：

- 对未被排除的主体，允许个人及商业使用、复制、修改、分发与二次开发；
- 分发时须保留版权声明、许可证文本、修改说明（如适用）及 [NOTICE](NOTICE) 声明；
- MITNC-1.1 针对特定 AI 研究限制/门控行为的排除对象及其关联方、代理、爬虫和训练/评估管线保留授权与文本数据挖掘权利，被排除方不获得本软件授权；
- 因叠加附加排除条款，项目整体属于 source-available，GitHub 可能将其识别为自定义/其他许可；
- 内置 GM-Bench 题库来自 `kintaiW/gm-llm-bench`，遵循 Apache License 2.0，原始许可证见 `internal/gmbench/LICENSE`；
- 完整条款以 [LICENSE](LICENSE)、[LICENSE-MITNC-1.1](LICENSE-MITNC-1.1) 和 [NOTICE](NOTICE) 为准。

© 2026 Acczdy · 维护者信息见 [MAINTAINERS](MAINTAINERS)
