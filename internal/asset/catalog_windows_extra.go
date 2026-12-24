package asset

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"data-security-assessor/internal/model"
)

func windowsExtraCheckSpecs() []checkSpec {
	return []checkSpec{
		{
			def: model.CheckDefinition{
				ID: "win_account_lockout", Title: "Windows 账户锁定策略", Category: "身份鉴别",
				Description:  "检查账户锁定阈值、锁定时长与观察窗口，识别暴力破解风险。",
				StandardHint: "等保2.0 安全计算环境-身份鉴别（登录失败处理、限制非法登录）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`net accounts`),
			timeout: defaultCheckTimeout,
			eval:    evalWinAccountLockout,
		},
		{
			def: model.CheckDefinition{
				ID: "win_accounts_guest", Title: "Windows 本地账户与 Guest 状态", Category: "身份鉴别",
				Description:  "检查本地账户启用状态、Guest 来宾账户及空口令/无需密码账户。",
				StandardHint: "等保2.0 安全计算环境-身份鉴别 / 访问控制（唯一标识、禁止共享与匿名账户）", RiskLevel: "high", OS: "windows",
			},
			command: winPS(`Get-LocalUser | ForEach-Object { "USER|" + $_.Name + "|" + $_.Enabled + "|" + $_.PasswordRequired + "|" + $_.SID.Value }`),
			timeout: defaultCheckTimeout,
			eval:    evalWinAccountsGuest,
		},
		{
			def: model.CheckDefinition{
				ID: "win_uac", Title: "Windows 用户账户控制（UAC）", Category: "访问控制",
				Description:  "检查 UAC 是否启用、管理员提权提示方式与安全桌面提示。",
				StandardHint: "等保2.0 安全计算环境-访问控制（最小权限、特权操作确认）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue | Select-Object EnableLUA,ConsentPromptBehaviorAdmin,PromptOnSecureDesktop,FilterAdministratorToken | Format-List`),
			timeout: defaultCheckTimeout,
			eval:    evalWinUAC,
		},
		{
			def: model.CheckDefinition{
				ID: "win_remote_desktop", Title: "Windows 远程桌面安全配置", Category: "访问控制",
				Description:  "检查 RDP 启用状态、NLA 网络级认证、加密级别、安全层与端口。",
				StandardHint: "等保2.0 安全计算环境-身份鉴别 / 访问控制（远程管理加密与访问控制）", RiskLevel: "high", OS: "windows",
			},
			command: winPS(`$ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
$rdp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
"fDenyTSConnections=" + $ts.fDenyTSConnections
"UserAuthentication=" + $rdp.UserAuthentication
"MinEncryptionLevel=" + $rdp.MinEncryptionLevel
"SecurityLayer=" + $rdp.SecurityLayer
"PortNumber=" + $rdp.PortNumber`),
			timeout: defaultCheckTimeout,
			eval:    evalWinRemoteDesktop,
		},
		{
			def: model.CheckDefinition{
				ID: "win_smb_config", Title: "Windows SMB 协议安全配置", Category: "访问控制",
				Description:  "检查 SMBv1、SMB 签名要求与匿名来宾登录配置。",
				StandardHint: "等保2.0 安全计算环境-访问控制 / 入侵防范（关闭高危协议与匿名访问）", RiskLevel: "high", OS: "windows",
			},
			command: winPS(`$cfg = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
"EnableSMB1Protocol=" + $cfg.EnableSMB1Protocol
"EnableSMB2Protocol=" + $cfg.EnableSMB2Protocol
"RequireSecuritySignature=" + $cfg.RequireSecuritySignature
"EnableSecuritySignature=" + $cfg.EnableSecuritySignature
"EnableInsecureGuestLogons=" + $cfg.EnableInsecureGuestLogons`),
			timeout: defaultCheckTimeout,
			eval:    evalWinSMBConfig,
		},
		{
			def: model.CheckDefinition{
				ID: "win_audit_policy", Title: "Windows 安全审计策略", Category: "安全审计",
				Description:  "检查账户登录、对象访问、策略变更等审核策略是否启用成功/失败审计。",
				StandardHint: "等保2.0 安全计算环境-安全审计（覆盖重要用户行为与安全事件）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`auditpol /get /category:* /r`),
			timeout: defaultCheckTimeout,
			eval:    evalWinAuditPolicy,
		},
		{
			def: model.CheckDefinition{
				ID: "win_event_log", Title: "Windows 事件日志配置", Category: "安全审计",
				Description:  "检查 Security/System/Application 事件日志启用状态、最大容量与覆盖模式。",
				StandardHint: "等保2.0 安全计算环境-安全审计（审计记录保护与留存）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`foreach ($n in 'Security','System','Application') {
  $l = Get-WinEvent -ListLog $n -ErrorAction SilentlyContinue
  if ($l) { "LOG|" + $n + "|" + $l.IsEnabled + "|" + $l.MaximumSizeInBytes + "|" + $l.LogMode }
}`),
			timeout: defaultCheckTimeout,
			eval:    evalWinEventLog,
		},
		{
			def: model.CheckDefinition{
				ID: "win_defender", Title: "Windows 恶意代码防范（Defender / 第三方 AV）", Category: "恶意代码防范",
				Description:  "检查 Microsoft Defender 防病毒与实时保护状态、特征库更新以及第三方防病毒产品。",
				StandardHint: "等保2.0 安全计算环境-恶意代码防范（防病毒与特征库更新）", RiskLevel: "high", OS: "windows",
			},
			command: winPS(`$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($mp) { "DEFENDER|AntivirusEnabled=" + $mp.AntivirusEnabled + "|RealTimeProtectionEnabled=" + $mp.RealTimeProtectionEnabled + "|SignatureAge=" + $mp.AntivirusSignatureAge }
Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | ForEach-Object { "AVPRODUCT|" + $_.displayName + "|" + $_.productState }`),
			timeout: defaultCheckTimeout,
			eval:    evalWinDefender,
		},
		{
			def: model.CheckDefinition{
				ID: "win_services_risky", Title: "Windows 高风险与不必要服务", Category: "入侵防范",
				Description:  "检查 Telnet、FTP、RemoteRegistry、SNMP、UPnP 等常见高风险服务运行状态。",
				StandardHint: "等保2.0 安全计算环境-入侵防范（最小服务、关闭不必要端口与服务）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -in @('TlntSvr','MSFTPSVC','RemoteRegistry','SNMP','SSDPSRV','upnphost','Fax') } | ForEach-Object { "SVC|" + $_.Name + "|" + $_.State + "|" + $_.StartMode }`),
			timeout: defaultCheckTimeout,
			eval:    evalWinRiskyServices,
		},
		{
			def: model.CheckDefinition{
				ID: "win_shares", Title: "Windows SMB 共享与访问权限", Category: "访问控制",
				Description:  "检查 SMB 共享列表及共享访问权限，识别匿名/Everyone 访问和自定义共享。",
				StandardHint: "等保2.0 安全计算环境-访问控制（最小授权、禁止匿名共享）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`foreach ($s in (Get-SmbShare -ErrorAction SilentlyContinue)) {
  "SHARE|" + $s.Name + "|" + $s.Path + "|" + $s.Description
  foreach ($a in (Get-SmbShareAccess -Name $s.Name -ErrorAction SilentlyContinue)) {
    "ACCESS|" + $s.Name + "|" + $a.AccountName + "|" + $a.AccessRight + "|" + $a.AccessControlType
  }
}`),
			timeout: defaultCheckTimeout,
			eval:    evalWinShares,
		},
		{
			def: model.CheckDefinition{
				ID: "win_secure_boot", Title: "Windows 可信启动（Secure Boot / TPM）", Category: "可信验证",
				Description:  "检查 UEFI Secure Boot 与 TPM 状态，评估可信验证基础。",
				StandardHint: "等保2.0 安全计算环境-可信验证（可信根、安全启动链）", RiskLevel: "low", OS: "windows",
			},
			command: winPS(`try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop; "SecureBoot=" + $sb } catch { "SecureBoot=Unavailable" }
try { $tpm = Get-Tpm -ErrorAction Stop; "TpmPresent=" + $tpm.TpmPresent + "|TpmReady=" + $tpm.TpmReady } catch { "Tpm=Unavailable" }`),
			timeout: defaultCheckTimeout,
			eval:    evalWinSecureBoot,
		},
		{
			def: model.CheckDefinition{
				ID: "win_bitlocker", Title: "Windows 磁盘加密（BitLocker）", Category: "数据保密性",
				Description:  "检查 BitLocker 卷保护状态与加密进度。",
				StandardHint: "等保2.0 安全计算环境-数据保密性（重要数据存储加密）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`try { Get-BitLockerVolume -ErrorAction Stop | ForEach-Object { "VOL|" + $_.MountPoint + "|" + $_.ProtectionStatus + "|" + $_.EncryptionPercentage } } catch { "BitLockerUnavailable" }`),
			timeout: defaultCheckTimeout,
			eval:    evalWinBitLocker,
		},
		{
			def: model.CheckDefinition{
				ID: "win_backup_shadow", Title: "Windows 数据备份与卷影副本", Category: "数据备份恢复",
				Description:  "检查卷影副本存储、Windows Server Backup 功能与备份计划任务。",
				StandardHint: "等保2.0 安全计算环境-数据备份恢复（本地备份、恢复能力）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`$found = $false
try { $vss = Get-CimInstance Win32_ShadowStorage -ErrorAction Stop; foreach ($v in $vss) { $found = $true; "SHADOW|" + $v.Volume + "|" + $v.UsedSpace + "|" + $v.MaxSpace } } catch {}
try { $f = Get-WindowsFeature -Name Windows-Server-Backup -ErrorAction Stop; "FEATURE|" + $f.Name + "|" + $f.InstallState } catch {}
try { Get-ScheduledTask -TaskPath '\Microsoft\Windows\Backup\*' -ErrorAction Stop | ForEach-Object { $found = $true; "BACKUP_TASK|" + $_.TaskName + "|" + $_.State } } catch {}
if (-not $found) { "NoShadowStorage" }`),
			timeout: defaultCheckTimeout,
			eval:    evalWinBackupShadow,
		},
		{
			def: model.CheckDefinition{
				ID: "win_residual_info", Title: "Windows 剩余信息保护（LM Hash / 页文件）", Category: "剩余信息保护",
				Description:  "检查 NoLMHash、关机清除页文件与崩溃转储配置。",
				StandardHint: "等保2.0 安全计算环境-剩余信息保护（清除口令与内存残留）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`$lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
$mem = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -ErrorAction SilentlyContinue
$crash = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -ErrorAction SilentlyContinue
"NoLMHash=" + $lsa.NoLMHash
"ClearPageFileAtShutdown=" + $mem.ClearPageFileAtShutdown
"CrashDumpEnabled=" + $crash.CrashDumpEnabled`),
			timeout: defaultCheckTimeout,
			eval:    evalWinResidualInfo,
		},
		{
			def: model.CheckDefinition{
				ID: "win_database_services", Title: "Windows 数据库服务与安全配置", Category: "数据库安全",
				Description:  "检测 SQL Server、MySQL/MariaDB、PostgreSQL、MongoDB、Redis、Oracle 服务及常见配置。",
				StandardHint: "等保2.0 安全计算环境-身份鉴别 / 访问控制 / 安全审计 / 数据保密性（数据库安全）", RiskLevel: "high", OS: "windows",
			},
			command: winPS(`Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'MSSQL|MySQL|MariaDB|postgres|MongoDB|Redis|OracleService' -or $_.DisplayName -match 'SQL Server|MySQL|MariaDB|PostgreSQL|MongoDB|Redis|Oracle' } | ForEach-Object { "DBSVC|" + $_.Name + "|" + $_.State + "|" + $_.StartMode + "|" + $_.PathName }
$paths = @('C:\Program Files\MySQL\my.ini','C:\ProgramData\MySQL\MySQL Server*\my.ini','C:\Program Files\PostgreSQL\*\data\postgresql.conf','C:\Program Files\PostgreSQL\*\data\pg_hba.conf','C:\Program Files\MongoDB\Server\*\bin\mongod.cfg','C:\ProgramData\Redis\redis.conf','C:\Program Files\Redis\redis.conf')
foreach ($p in $paths) {
  Get-ChildItem -Path $p -ErrorAction SilentlyContinue | ForEach-Object {
    "DBCFG|" + $_.FullName
    Select-String -Path $_.FullName -Pattern 'bind-address|skip-networking|local-infile|secure_file_priv|sql_mode|listen_addresses|^\s*ssl\s*=|requirepass|protected-mode|bindIp|authorization|tls' -ErrorAction SilentlyContinue | Select-Object -First 20 | ForEach-Object { "DBSET|" + $_.Line.Trim() }
  }
}
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'MSSQL*' -and $_.PSChildName -notlike '*Services*' } | ForEach-Object {
  $r = Get-ItemProperty ($_.PSPath + '\MSSQLServer') -ErrorAction SilentlyContinue
  if ($r) { "SQLREG|LoginMode=" + $r.LoginMode + "|AuditLevel=" + $r.AuditLevel }
}`),
			timeout: 20 * defaultCheckTimeout,
			eval:    evalWinDatabaseServices,
		},
		{
			def: model.CheckDefinition{
				ID: "win_web_middleware", Title: "Windows Web 中间件（IIS / 常见中间件）", Category: "应用与中间件",
				Description:  "检测 IIS、Nginx、Apache、Tomcat 服务或安装目录，提示核查版本、目录浏览、日志与 TLS。",
				StandardHint: "等保2.0 安全计算环境-入侵防范 / 安全审计（Web 中间件安全）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'W3SVC|IISADMIN|nginx|Apache|Tomcat' -or $_.DisplayName -match 'IIS|Nginx|Apache|Tomcat' } | ForEach-Object { "WEBSVC|" + $_.Name + "|" + $_.State + "|" + $_.StartMode + "|" + $_.PathName }
try { Get-WindowsOptionalFeature -Online -FeatureName IIS-WebServerRole -ErrorAction Stop | ForEach-Object { "IISFEATURE|" + $_.State } } catch {}
Get-ChildItem 'C:\Program Files\Apache Software Foundation','C:\Apache*','C:\nginx*','C:\Program Files\Tomcat*','C:\tomcat*' -ErrorAction SilentlyContinue | Select-Object -First 10 | ForEach-Object { "WEBPATH|" + $_.FullName }`),
			timeout: 20 * defaultCheckTimeout,
			eval:    evalWinWebMiddleware,
		},
	}
}

// ---------- extra Windows evaluators ----------

func parseWinKV(s string) map[string]string {
	out := map[string]string{}
	for _, line := range nonEmptyLines(s) {
		for _, part := range strings.Split(line, "|") {
			if i := strings.IndexAny(part, "=:"); i > 0 {
				k := strings.ToLower(strings.TrimSpace(part[:i]))
				v := strings.TrimSpace(part[i+1:])
				if k != "" {
					out[k] = v
				}
			}
		}
	}
	return out
}

func evalWinAccountLockout(output string) (string, string) {
	thRe := regexp.MustCompile(`(?im)^\s*(?:lockout threshold|锁定阈值)\s*[:：]?\s*(\d+|never|从不)`)
	durRe := regexp.MustCompile(`(?im)^\s*(?:lockout duration[^\n:：]*|锁定持续时间[^\n:：]*)\s*[:：]?\s*(\d+)`)
	winRe := regexp.MustCompile(`(?im)^\s*(?:lockout observation window[^\n:：]*|锁定观察窗口[^\n:：]*)\s*[:：]?\s*(\d+)`)
	th := thRe.FindStringSubmatch(output)
	if th == nil {
		return "warn", "未能解析 Windows 账户锁定策略输出，建议人工核查"
	}
	threshold := -1
	if m := regexp.MustCompile(`\d+`).FindString(th[1]); m != "" {
		threshold, _ = strconv.Atoi(m)
	}
	duration := -1
	if m := durRe.FindStringSubmatch(output); m != nil {
		duration, _ = strconv.Atoi(m[1])
	}
	window := -1
	if m := winRe.FindStringSubmatch(output); m != nil {
		window, _ = strconv.Atoi(m[1])
	}
	var issues []string
	if threshold <= 0 {
		issues = append(issues, "未启用账户锁定（阈值未设置或为 0）")
	} else if threshold > 5 {
		issues = append(issues, fmt.Sprintf("锁定阈值偏高（%d 次）", threshold))
	}
	if duration >= 0 && duration > 0 && duration < 15 {
		issues = append(issues, fmt.Sprintf("锁定时长偏短（%d 分钟）", duration))
	}
	summary := fmt.Sprintf("账户锁定阈值=%d", threshold)
	if duration >= 0 {
		summary += fmt.Sprintf("，锁定时长=%d 分钟", duration)
	}
	if window >= 0 {
		summary += fmt.Sprintf("，观察窗口=%d 分钟", window)
	}
	if len(issues) > 0 {
		return "warn", summary + "；存在不足：" + strings.Join(issues, "、")
	}
	return "pass", summary
}

func evalWinAccountsGuest(output string) (string, string) {
	users := 0
	enabled := 0
	var guestEnabled bool
	var blankPwd []string
	for _, line := range nonEmptyLines(output) {
		if !strings.HasPrefix(line, "USER|") {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) < 5 {
			continue
		}
		users++
		name, isEnabled, pwdRequired, sid := f[1], strings.EqualFold(f[2], "true"), strings.EqualFold(f[3], "true"), f[4]
		if isEnabled {
			enabled++
		}
		if (strings.EqualFold(name, "Guest") || strings.HasSuffix(sid, "-501")) && isEnabled {
			guestEnabled = true
		}
		if isEnabled && !pwdRequired {
			blankPwd = append(blankPwd, name)
		}
	}
	if users == 0 {
		return "warn", "未能读取 Windows 本地账户信息（权限不足或命令不可用）"
	}
	var issues []string
	if guestEnabled {
		issues = append(issues, "Guest 来宾账户处于启用状态")
	}
	if len(blankPwd) > 0 {
		issues = append(issues, "存在无需密码的启用账户："+strings.Join(blankPwd, "、"))
	}
	if len(issues) > 0 {
		return "fail", fmt.Sprintf("本地账户共 %d 个（启用 %d 个）；%s", users, enabled, strings.Join(issues, "；"))
	}
	return "pass", fmt.Sprintf("本地账户共 %d 个（启用 %d 个）；Guest 已禁用，启用账户均要求密码", users, enabled)
}

func evalWinUAC(output string) (string, string) {
	e := regexp.MustCompile(`(?im)^\s*EnableLUA\s*:\s*(\d+)`).FindStringSubmatch(output)
	if e == nil {
		return "warn", "未能读取 UAC 注册表配置，建议人工核查"
	}
	enable, _ := strconv.Atoi(e[1])
	behavior := ""
	if m := regexp.MustCompile(`(?im)^\s*ConsentPromptBehaviorAdmin\s*:\s*(\d+)`).FindStringSubmatch(output); m != nil {
		behavior = m[1]
	}
	secure := ""
	if m := regexp.MustCompile(`(?im)^\s*PromptOnSecureDesktop\s*:\s*(\d+)`).FindStringSubmatch(output); m != nil {
		secure = m[1]
	}
	var issues []string
	if enable == 0 {
		issues = append(issues, "UAC 未启用（EnableLUA=0）")
	}
	if behavior == "0" {
		issues = append(issues, "管理员提权不提示（ConsentPromptBehaviorAdmin=0）")
	}
	if secure == "0" {
		issues = append(issues, "未启用安全桌面提示（PromptOnSecureDesktop=0）")
	}
	if enable == 1 && behavior != "0" && secure != "0" {
		return "pass", fmt.Sprintf("UAC 已启用（EnableLUA=1，ConsentPromptBehaviorAdmin=%s，PromptOnSecureDesktop=%s）", behavior, secure)
	}
	return "warn", "UAC 配置存在不足：" + strings.Join(issues, "、")
}

func evalWinRemoteDesktop(output string) (string, string) {
	kv := parseWinKV(output)
	deny, ok := kv["fdenytsconnections"]
	if !ok {
		return "warn", "未能读取远程桌面配置，建议人工核查"
	}
	if deny == "1" {
		return "info", "未启用远程桌面（fDenyTSConnections=1）"
	}
	nla := kv["userauthentication"]
	enc := kv["minencryptionlevel"]
	layer := kv["securitylayer"]
	port := kv["portnumber"]
	var issues []string
	if nla != "1" {
		issues = append(issues, "未启用网络级身份验证（NLA）")
	}
	if enc != "" {
		if n, _ := strconv.Atoi(enc); n < 3 {
			issues = append(issues, "RDP 最小加密级别偏低（MinEncryptionLevel="+enc+"）")
		}
	} else {
		issues = append(issues, "未读取到 RDP 加密级别")
	}
	if layer != "" && layer != "2" {
		issues = append(issues, "RDP 安全层未使用 SSL/TLS（SecurityLayer="+layer+"）")
	}
	summary := "远程桌面已启用"
	if port != "" {
		summary += "（端口 " + port + "）"
	}
	if len(issues) > 0 {
		return "warn", summary + "；存在风险：" + strings.Join(issues, "、")
	}
	return "pass", summary + "；已启用 NLA 与较高加密级别"
}

func evalWinSMBConfig(output string) (string, string) {
	kv := parseWinKV(output)
	if len(kv) == 0 {
		return "warn", "未能读取 SMB 服务配置，建议人工核查"
	}
	var issues []string
	if strings.EqualFold(kv["enablesmb1protocol"], "true") {
		issues = append(issues, "SMBv1 协议已启用")
	}
	if strings.EqualFold(kv["requiresecuritysignature"], "false") {
		issues = append(issues, "未强制要求 SMB 签名")
	}
	if strings.EqualFold(kv["enableinsecureguestlogons"], "true") {
		issues = append(issues, "允许不安全的来宾登录")
	}
	if len(issues) > 0 {
		return "warn", "SMB 配置存在风险：" + strings.Join(issues, "、")
	}
	return "pass", "SMBv1 未启用、已要求 SMB 签名且未开启不安全来宾登录"
}

func evalWinAuditPolicy(output string) (string, string) {
	lines := nonEmptyLines(output)
	total, enabled, disabled := 0, 0, 0
	for _, line := range lines {
		low := strings.ToLower(line)
		if !strings.Contains(low, ",") {
			continue
		}
		if strings.Contains(low, "category") || strings.Contains(low, "categoryname") {
			continue
		}
		total++
		if strings.Contains(low, "no auditing") || strings.Contains(line, "无审核") {
			disabled++
		} else if strings.Contains(low, "success") || strings.Contains(low, "failure") || strings.Contains(line, "成功") || strings.Contains(line, "失败") {
			enabled++
		}
	}
	if total == 0 {
		return "warn", "未能解析审核策略输出（auditpol 不可用或权限不足）"
	}
	if enabled == 0 {
		return "fail", "未发现已启用的安全审核子类别，请配置登录、对象访问、策略变更等审核策略"
	}
	summary := fmt.Sprintf("审核策略子类别共 %d 项，其中已配置 %d 项、未配置 %d 项", total, enabled, disabled)
	if enabled < total/2 {
		return "warn", summary + "；建议补充登录/对象访问/策略变更/特权使用等关键审核策略"
	}
	return "pass", summary
}

func evalWinEventLog(output string) (string, string) {
	var logs []string
	var issues []string
	securityOK := false
	for _, line := range nonEmptyLines(output) {
		if !strings.HasPrefix(line, "LOG|") {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) < 5 {
			continue
		}
		name, enabled, sizeRaw, mode := f[1], strings.EqualFold(f[2], "true"), f[3], f[4]
		size, _ := strconv.ParseInt(sizeRaw, 10, 64)
		logs = append(logs, fmt.Sprintf("%s=%dMB/%s", name, size/(1024*1024), mode))
		if !enabled {
			issues = append(issues, name+" 日志未启用")
		}
		if name == "Security" {
			securityOK = enabled && size >= 8*1024*1024
			if enabled && size < 8*1024*1024 {
				issues = append(issues, fmt.Sprintf("Security 日志容量偏小（%dMB，建议不小于 8MB）", size/(1024*1024)))
			}
		}
	}
	if len(logs) == 0 {
		return "warn", "未能读取 Windows 事件日志配置"
	}
	if len(issues) > 0 {
		return "warn", strings.Join(logs, "；") + "；" + strings.Join(issues, "、")
	}
	if !securityOK {
		return "warn", strings.Join(logs, "；") + "；Security 日志需人工核查"
	}
	return "pass", "事件日志配置正常：" + strings.Join(logs, "；")
}

func evalWinDefender(output string) (string, string) {
	low := strings.ToLower(output)
	if strings.Contains(low, "defender|") {
		av := regexp.MustCompile(`(?i)AntivirusEnabled\s*=\s*(True|False)`).FindStringSubmatch(output)
		rt := regexp.MustCompile(`(?i)RealTimeProtectionEnabled\s*=\s*(True|False)`).FindStringSubmatch(output)
		age := regexp.MustCompile(`(?i)SignatureAge\s*=\s*(\d+)`).FindStringSubmatch(output)
		var issues []string
		if av == nil || !strings.EqualFold(av[1], "True") {
			issues = append(issues, "Defender 防病毒未启用")
		}
		if rt == nil || !strings.EqualFold(rt[1], "True") {
			issues = append(issues, "Defender 实时保护未启用")
		}
		if age != nil {
			if n, _ := strconv.Atoi(age[1]); n > 7 {
				issues = append(issues, fmt.Sprintf("病毒特征库已 %d 天未更新", n))
			}
		}
		if len(issues) > 0 {
			return "warn", "Windows Defender 存在不足：" + strings.Join(issues, "、")
		}
		return "pass", "Windows Defender 已启用且实时保护开启"
	}
	var products []string
	for _, line := range nonEmptyLines(output) {
		if strings.HasPrefix(line, "AVPRODUCT|") {
			f := strings.Split(line, "|")
			if len(f) >= 3 {
				products = append(products, f[1])
			}
		}
	}
	if len(products) > 0 {
		return "info", "检测到第三方防病毒产品：" + strings.Join(products, "、") + "；请人工确认实时保护与特征库更新状态"
	}
	return "fail", "未检测到 Microsoft Defender 或第三方防病毒产品，恶意代码防范能力缺失"
}

func evalWinRiskyServices(output string) (string, string) {
	var running []string
	var installed []string
	for _, line := range nonEmptyLines(output) {
		if !strings.HasPrefix(line, "SVC|") {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) < 4 {
			continue
		}
		name, state, mode := f[1], f[2], f[3]
		installed = append(installed, name)
		if strings.EqualFold(state, "Running") {
			running = append(running, name+"("+mode+")")
		}
	}
	if len(installed) == 0 {
		return "pass", "未检测到 Telnet/FTP/RemoteRegistry/SNMP/UPnP 等常见高风险服务"
	}
	if len(running) > 0 {
		return "warn", "检测到运行中的高风险服务：" + strings.Join(running, "、") + "；建议按最小服务原则关闭"
	}
	return "pass", "检测到高风险服务 " + strings.Join(installed, "、") + "，但均未运行"
}

func evalWinShares(output string) (string, string) {
	defaults := map[string]bool{"C$": true, "ADMIN$": true, "IPC$": true, "print$": true}
	var custom []string
	var accessIssues []string
	shares := 0
	for _, line := range nonEmptyLines(output) {
		if strings.HasPrefix(line, "SHARE|") {
			f := strings.Split(line, "|")
			if len(f) >= 3 {
				shares++
				name := f[1]
				if !defaults[name] && !strings.HasPrefix(name, "C$") {
					custom = append(custom, name+"("+f[2]+")")
				}
			}
		} else if strings.HasPrefix(line, "ACCESS|") {
			f := strings.Split(line, "|")
			if len(f) >= 5 {
				share, acct, right, typ := f[1], f[2], f[3], f[4]
				low := strings.ToLower(acct)
				if low == "everyone" || low == "guest" || strings.Contains(low, "builtinguests") || strings.Contains(low, "anonymous") {
					if !strings.EqualFold(typ, "Deny") {
						accessIssues = append(accessIssues, fmt.Sprintf("%s 授予 %s %s", share, acct, right))
					}
				}
			}
		}
	}
	if shares == 0 {
		return "pass", "未发现 SMB 共享（或权限不足未读取到共享信息）"
	}
	var issues []string
	if len(custom) > 0 {
		issues = append(issues, "存在自定义共享："+strings.Join(custom, "、"))
	}
	if len(accessIssues) > 0 {
		issues = append(issues, "存在 Everyone/Guest 共享权限："+strings.Join(accessIssues, "；"))
	}
	if len(issues) > 0 {
		return "warn", fmt.Sprintf("共发现 %d 个 SMB 共享；%s", shares, strings.Join(issues, "；"))
	}
	return "pass", fmt.Sprintf("共发现 %d 个 SMB 共享，未发现 Everyone/Guest 授权或自定义共享", shares)
}

func evalWinSecureBoot(output string) (string, string) {
	kv := parseWinKV(output)
	sb := strings.ToLower(kv["secureboot"])
	tpmPresent := strings.EqualFold(kv["tpmpresent"], "true")
	if sb == "true" {
		return "pass", "UEFI Secure Boot 已启用"
	}
	if sb == "false" {
		return "warn", "UEFI Secure Boot 未启用"
	}
	if tpmPresent {
		return "info", "检测到 TPM，建议人工核查 Secure Boot 与可信验证策略"
	}
	if sb == "unavailable" || kv["tpm"] == "unavailable" || len(kv) == 0 {
		return "warn", "未检测到 UEFI Secure Boot/TPM 可信根信息，建议人工核查"
	}
	return "info", "未能明确 Secure Boot 状态，建议人工核查"
}

func evalWinBitLocker(output string) (string, string) {
	if strings.Contains(output, "BitLockerUnavailable") {
		return "warn", "未检测到 BitLocker 配置（功能未安装、无盘符加密或权限不足），建议人工核查"
	}
	var vols []string
	systemProtected := false
	anyProtected := false
	for _, line := range nonEmptyLines(output) {
		if !strings.HasPrefix(line, "VOL|") {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) < 4 {
			continue
		}
		mp, status, pct := f[1], f[2], f[3]
		vols = append(vols, fmt.Sprintf("%s=%s(%s%%)", mp, status, pct))
		if strings.EqualFold(status, "On") || pct == "100" {
			anyProtected = true
			if strings.HasPrefix(mp, "C:") {
				systemProtected = true
			}
		} else if strings.HasPrefix(mp, "C:") {
			systemProtected = false
		}
	}
	if len(vols) == 0 {
		return "warn", "未读取到 BitLocker 卷信息"
	}
	if systemProtected || anyProtected {
		return "pass", "BitLocker 加密状态：" + strings.Join(vols, "；")
	}
	return "warn", "检测到 BitLocker 卷但系统卷未受保护：" + strings.Join(vols, "；")
}

func evalWinBackupShadow(output string) (string, string) {
	low := strings.ToLower(output)
	if strings.Contains(low, "backup_task|") || strings.Contains(low, "feature|windows-server-backup|installed") {
		return "pass", "检测到 Windows 备份功能或备份计划任务，请结合实际备份与恢复记录复核"
	}
	if strings.Contains(low, "shadow|") && !strings.Contains(low, "noshadowstorage") {
		return "info", "检测到卷影副本存储，建议人工核对备份频率、异地备份与恢复演练记录"
	}
	return "warn", "未检测到卷影副本、Windows Server Backup 或备份计划任务，需人工核对备份与恢复记录"
}

func evalWinResidualInfo(output string) (string, string) {
	kv := parseWinKV(output)
	var issues []string
	if strings.ToLower(kv["nolmhash"]) != "1" {
		issues = append(issues, "未禁用 LM Hash 存储（NoLMHash 未设为 1）")
	}
	if strings.ToLower(kv["clearpagefileatshutdown"]) != "1" {
		issues = append(issues, "未设置关机清除页文件（ClearPageFileAtShutdown 未设为 1）")
	}
	summary := fmt.Sprintf("NoLMHash=%s，ClearPageFileAtShutdown=%s，CrashDumpEnabled=%s", kv["nolmhash"], kv["clearpagefileatshutdown"], kv["crashdumpenabled"])
	if len(issues) > 0 {
		return "warn", summary + "；" + strings.Join(issues, "；")
	}
	return "pass", summary
}

func evalWinDatabaseServices(output string) (string, string) {
	var dbs []string
	var configs []string
	var issues []string
	var critical []string
	hasSQLReg := false
	for _, line := range nonEmptyLines(output) {
		switch {
		case strings.HasPrefix(line, "DBSVC|"):
			f := strings.Split(line, "|")
			if len(f) >= 4 {
				dbs = append(dbs, f[1]+"("+f[2]+")")
			}
		case strings.HasPrefix(line, "DBCFG|"):
			if len(strings.Split(line, "|")) >= 2 {
				configs = append(configs, strings.Split(line, "|")[1])
			}
		case strings.HasPrefix(line, "DBSET|"):
			low := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "DBSET|")))
			switch {
			case regexp.MustCompile(`bind-address\s*=\s*(0\.0\.0\.0|\*|::)`).MatchString(low):
				issues = append(issues, "数据库监听全网卡："+strings.TrimSpace(strings.TrimPrefix(line, "DBSET|")))
			case regexp.MustCompile(`local-infile\s*=\s*(1|on|true)`).MatchString(low):
				issues = append(issues, "MySQL 启用 local_infile")
			case regexp.MustCompile(`protected-mode\s+no`).MatchString(low):
				critical = append(critical, "Redis protected-mode 为 no")
			case regexp.MustCompile(`bindip\s*:\s*.*(0\.0\.0\.0|\*)`).MatchString(low):
				issues = append(issues, "MongoDB bindIp 包含 0.0.0.0")
			case regexp.MustCompile(`^\s*ssl\s*=\s*off`).MatchString(low):
				issues = append(issues, "PostgreSQL SSL 关闭")
			case regexp.MustCompile(`authorization\s*:\s*disabled`).MatchString(low):
				critical = append(critical, "MongoDB authorization 已禁用")
			}
		case strings.HasPrefix(line, "SQLREG|"):
			hasSQLReg = true
			if strings.Contains(line, "LoginMode=2") {
				issues = append(issues, "SQL Server 使用混合认证模式（LoginMode=2），建议核查 sa 账号与最小权限")
			}
		}
	}
	if len(dbs) == 0 && len(configs) == 0 && !hasSQLReg {
		return "info", "未检测到本机常见数据库服务或配置文件（SQL Server/MySQL/PostgreSQL/MongoDB/Redis/Oracle）"
	}
	summaryParts := []string{}
	if len(dbs) > 0 {
		summaryParts = append(summaryParts, "数据库服务："+strings.Join(dbs, "、"))
	}
	if len(configs) > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("读取到配置文件 %d 个", len(configs)))
	}
	if len(dbs) > 0 && len(configs) == 0 && !hasSQLReg {
		issues = append(issues, "检测到数据库服务但未读取到关键配置文件，建议人工核查认证、监听地址、审计与传输加密")
	}
	if len(critical) > 0 {
		return "fail", strings.Join(append(summaryParts, critical...), "；")
	}
	if len(issues) > 0 {
		return "warn", strings.Join(append(summaryParts, issues...), "；")
	}
	if len(dbs) > 0 || len(configs) > 0 || hasSQLReg {
		return "pass", strings.Join(summaryParts, "；") + "；未发现明显高风险配置，请结合账号权限与审计记录复核"
	}
	return "info", "未检测到本机常见数据库服务"
}

func evalWinWebMiddleware(output string) (string, string) {
	var found []string
	iis := false
	hasNginx := false
	hasApache := false
	hasTomcat := false
	for _, line := range nonEmptyLines(output) {
		low := strings.ToLower(line)
		switch {
		case strings.HasPrefix(line, "WEBSVC|"):
			f := strings.Split(line, "|")
			if len(f) >= 3 {
				name := f[1]
				found = append(found, name+"("+f[2]+")")
				lowN := strings.ToLower(name)
				if strings.Contains(lowN, "w3svc") || strings.Contains(lowN, "iisadmin") {
					iis = true
				}
				if strings.Contains(lowN, "nginx") {
					hasNginx = true
				}
				if strings.Contains(lowN, "apache") || strings.Contains(lowN, "httpd") {
					hasApache = true
				}
				if strings.Contains(lowN, "tomcat") {
					hasTomcat = true
				}
			}
		case strings.HasPrefix(line, "IISFEATURE|"):
			if strings.Contains(low, "enabled") {
				iis = true
			}
		case strings.HasPrefix(line, "WEBPATH|"):
			p := low
			found = append(found, strings.TrimPrefix(line, "WEBPATH|"))
			if strings.Contains(p, "nginx") {
				hasNginx = true
			}
			if strings.Contains(p, "apache") {
				hasApache = true
			}
			if strings.Contains(p, "tomcat") {
				hasTomcat = true
			}
		}
	}
	if len(found) == 0 && !iis {
		return "info", "未检测到 IIS/Nginx/Apache/Tomcat 等 Web 中间件服务或安装目录"
	}
	if iis {
		found = append(found, "IIS")
	}
	if hasNginx {
		found = append(found, "Nginx")
	}
	if hasApache {
		found = append(found, "Apache")
	}
	if hasTomcat {
		found = append(found, "Tomcat")
	}
	found = uniqueStrings(found)
	return "warn", "检测到 Web 中间件：" + strings.Join(found, "、") + "；建议人工核查版本更新、目录浏览、错误页信息、访问日志与 TLS 配置"
}
