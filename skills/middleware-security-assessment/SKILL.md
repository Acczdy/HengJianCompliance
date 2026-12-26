---
name: middleware-security-assessment
description: "Web中间件安全专项评估流程。当用户要求核查Nginx、Apache、Tomcat、IIS、WebLogic等中间件版本、安全配置、目录浏览、管理后台、日志、TLS或漏洞整改时使用。"
license: "Internal assessment workflow"
---

# Web 中间件安全专项评估

## 适用场景
- 资产或材料中出现 Nginx、Apache/httpd、Tomcat、IIS、WebLogic、WebSphere、PHP-FPM 等 Web 中间件；
- 需要核查等保安全计算环境中的身份鉴别、访问控制、入侵防范、安全审计、数据保密性；
- 需要结合主机 MCP 检查、配置截图、扫描报告和人工核验，不漏掉中间件层风险。

## 检查要点
1. **基础信息与补丁**
   - 确认中间件类型、版本、运行用户、部署目录、监听端口、是否对外暴露；
   - 核查版本/EOL、最近补丁与公开高危漏洞修复情况；版本信息需有配置、命令输出或截图证据。
2. **Nginx**
   - `server_tokens off`（隐藏版本）；`autoindex off`（禁止目录浏览）；`access_log` / `error_log` 开启并留存；
   - TLS 仅启用安全协议（TLSv1.2/1.3，禁用 TLS1.0/1.1），限制弱口令套件；
   - 限制请求体大小、请求方法、管理接口和敏感路径（`.git/.env/备份文件`），配置错误页。
3. **Apache/httpd**
   - `ServerTokens Prod`/`ProductOnly`、`ServerSignature Off`、`Options -Indexes`；
   - `TraceEnable Off`；访问/错误日志开启并保护；TLS 协议与 cipher 配置；避免以 root 运行。
4. **Tomcat/Java 应用服务器**
   - 删除或限制 `manager`、`host-manager`、`docs`、`examples`；禁用或限制 AJP 连接器；
   - 核查是否已修改默认 shutdown 端口/口令、是否非 root 运行；检查 JVM/应用日志和错误页；核查 manager 弱口令和远程部署权限。
5. **IIS（Windows）**
   - 检查目录浏览、详细错误页、默认文档、IIS 版本/补丁、日志、TLS、应用程序池身份和最小权限；
   - 结合 Windows 本地采集和 MCP host/system 资产信息，不凭猜测判断。
6. **应用与日志**
   - 关键操作和访问日志是否留存、是否包含时间/用户/来源/结果；日志权限和集中审计；
   - 上传目录禁止脚本执行、敏感文件保护、后台访问来源限制、错误页不泄露堆栈/版本。

## 执行方式
- Linux 主机可调用 `mcp__host__host_check_middleware`、`host_check_security`（groups 含 middleware）或 `run_asset_assessment`；Windows 主机使用本地采集脚本并上传结果。
- 结合 `list_evidence` / `search_evidence` 查阅中间件配置截图、扫描报告和运维记录；没有证据时标记“未见相关材料”，不要推断为安全。
- 输出中间件类型、检查项、风险、证据位置和整改优先级；需要保存核查记录时调用 `run_asset_assessment`，记录/报告按标准映射。

## 注意事项
- 不执行修改配置、重载服务、删除应用等写操作；
- 不把版本号直接等同于漏洞结论，需结合版本、补丁和配置证据；
- 管理后台/目录浏览/默认示例/弱口令属于常见高风险项，需重点确认访问限制证据。
