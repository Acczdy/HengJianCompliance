package asset

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"data-security-assessor/internal/model"
)

func linuxExtraCheckSpecs() []checkSpec {
	return []checkSpec{
		{
			def: model.CheckDefinition{
				ID: "linux_login_lockout", Title: "登录失败锁定策略", Category: "身份鉴别",
				Description:  "检查 PAM faillock/tally 登录失败处理配置、失败阈值与锁定时间。",
				StandardHint: "等保2.0 安全计算环境-身份鉴别（登录失败处理、限制非法登录）", RiskLevel: "medium", OS: "linux",
			},
			command: `echo '---PAM---'; grep -HnE '^[[:space:]]*[^#].*pam_(faillock|tally)' /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/common-auth /etc/pam.d/login 2>/dev/null | head -n 20; echo '---FAILLOCK---'; grep -Ev '^[[:space:]]*(#|$)' /etc/security/faillock.conf 2>/dev/null | head -n 20`,
			timeout: defaultCheckTimeout,
			eval:    evalLoginLockout,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_session_timeout", Title: "会话超时与登录环境", Category: "身份鉴别",
				Description:  "检查 TMOUT、SSH ClientAlive 超时与默认 umask 等登录会话安全配置。",
				StandardHint: "等保2.0 安全计算环境-身份鉴别（登录连接超时自动退出） / 访问控制", RiskLevel: "low", OS: "linux",
			},
			command: `echo '---TMOUT---'; grep -RHEn '^[[:space:]]*(export[[:space:]]+)?TMOUT=' /etc/profile /etc/bashrc /etc/profile.d 2>/dev/null | head -n 20; echo '---SSH---'; sshd -T 2>/dev/null | grep -Ei '^(clientaliveinterval|clientalivecountmax) ' | head -n 5; echo '---UMASK---'; grep -RHEn '^[[:space:]]*umask[[:space:]]+' /etc/profile /etc/bashrc /etc/profile.d 2>/dev/null | head -n 10`,
			timeout: defaultCheckTimeout,
			eval:    evalSessionTimeout,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_mandatory_access", Title: "强制访问控制（SELinux / AppArmor）", Category: "访问控制",
				Description:  "检查 SELinux 或 AppArmor 是否启用并处于强制模式。",
				StandardHint: "等保2.0 安全计算环境-访问控制（强制访问控制、最小权限）", RiskLevel: "medium", OS: "linux",
			},
			command: `echo '---SELINUX---'; (getenforce 2>/dev/null || cat /sys/fs/selinux/enforce 2>/dev/null || echo 'selinux-unavailable'); echo '---APPARMOR---'; (command -v aa-status >/dev/null 2>&1 && aa-status 2>/dev/null | head -n 8) || cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo 'apparmor-unavailable'; echo '---POLICY---'; grep -Ev '^[[:space:]]*(#|$)' /etc/selinux/config 2>/dev/null | head -n 10`,
			timeout: defaultCheckTimeout,
			eval:    evalMandatoryAccess,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_malware_protection", Title: "恶意代码与 EDR 防护", Category: "恶意代码防范",
				Description:  "检查常见防病毒、HIDS/EDR 代理进程、服务或软件包是否存在。",
				StandardHint: "等保2.0 安全计算环境-恶意代码防范（恶意代码检测与防范）", RiskLevel: "medium", OS: "linux",
			},
			command: `echo '---PROC---'; ps -eo comm= 2>/dev/null | grep -Ei 'clamd|freshclam|falcon|crowdstrike|mdatp|wazuh|ossec|sophos|kaspersky|trendmicro|sentinel|elastic-agent' | sort -u | head -n 20; echo '---SVC---'; systemctl list-units --type=service --state=running --no-legend 2>/dev/null | grep -Ei 'clam|falcon|crowdstrike|mdatp|wazuh|ossec|sophos|kaspersky|trendmicro|sentinel' | head -n 10; echo '---PKG---'; (rpm -qa 2>/dev/null | grep -Ei 'clamav|falcon|crowdstrike|mdatp|wazuh|ossec|sophos|kaspersky|trendmicro' || dpkg -l 2>/dev/null | awk '/^ii/{print $2}' | grep -Ei 'clamav|falcon|crowdstrike|mdatp|wazuh|ossec|sophos|kaspersky|trendmicro') | head -n 20`,
			timeout: defaultCheckTimeout,
			eval:    evalMalwareProtection,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_file_integrity", Title: "文件完整性校验与异常权限文件", Category: "可信验证",
				Description:  "检查 AIDE/Tripwire 完整性校验配置，列出 SUID/SGID 文件及世界可写文件。",
				StandardHint: "等保2.0 安全计算环境-可信验证 / 入侵防范（完整性校验、文件权限）", RiskLevel: "medium", OS: "linux",
			},
			command: `echo '---TOOLS---'; (command -v aide >/dev/null 2>&1 && echo 'aide-installed') || true; (command -v tripwire >/dev/null 2>&1 && echo 'tripwire-installed') || true; ls -ld /var/lib/aide /var/lib/tripwire 2>/dev/null | head -n 5; echo '---SUID---'; find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | head -n 30; echo '---WW---'; find /etc /usr/local /opt -xdev -type f -perm -0002 2>/dev/null | head -n 20`,
			timeout: 20 * time.Second,
			eval:    evalFileIntegrity,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_cron_security", Title: "计划任务与 Cron 配置", Category: "访问控制",
				Description:  "检查 cron/at 目录与关键文件权限、任务文件及服务状态。",
				StandardHint: "等保2.0 安全计算环境-访问控制 / 入侵防范（计划任务与文件权限）", RiskLevel: "medium", OS: "linux",
			},
			command: `echo '---PERMS---'; for f in /etc/crontab /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny /etc/anacrontab; do [ -e "$f" ] && stat -c '%a %U:%G %n' "$f"; done; for d in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /var/spool/cron /var/spool/cron/crontabs /var/spool/at; do [ -d "$d" ] && stat -c '%a %U:%G %n' "$d"; done; echo '---JOBS---'; ls -l /etc/cron.d /var/spool/cron/crontabs /var/spool/cron 2>/dev/null | head -n 30; echo '---SVC---'; systemctl is-active crond 2>/dev/null || systemctl is-active cron 2>/dev/null || true`,
			timeout: defaultCheckTimeout,
			eval:    evalCronSecurity,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_kernel_hardening", Title: "内核网络与内存加固参数", Category: "入侵防范",
				Description:  "检查 IP 转发、重定向、源路由、SYN Cookie、ASLR、dmesg/ptrace 限制与 core dump 参数。",
				StandardHint: "等保2.0 安全计算环境-入侵防范 / 访问控制（内核加固）", RiskLevel: "medium", OS: "linux",
			},
			command: `sysctl -n net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.accept_source_route net.ipv4.tcp_syncookies kernel.randomize_va_space kernel.dmesg_restrict kernel.yama.ptrace_scope fs.suid_dumpable 2>/dev/null | awk '{print "V"NR"="$0}'; echo '---SYSCTL---'; grep -RHEv '^[[:space:]]*(#|$)' /etc/sysctl.conf /etc/sysctl.d 2>/dev/null | grep -Ei 'ip_forward|accept_redirects|send_redirects|accept_source_route|syncookies|randomize_va_space|dmesg_restrict|ptrace_scope|suid_dumpable' | head -n 30`,
			timeout: defaultCheckTimeout,
			eval:    evalKernelHardening,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_log_retention", Title: "日志留存与远程日志", Category: "安全审计",
				Description:  "检查 journald/rsyslog/logrotate 的持久化、留存周期与远程日志转发配置。",
				StandardHint: "等保2.0 安全计算环境-安全审计（审计记录保护、留存不少于六个月）", RiskLevel: "medium", OS: "linux",
			},
			command: `echo '---JOURNALD---'; grep -Ev '^[[:space:]]*(#|$)' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf 2>/dev/null | head -n 20; echo '---RSYSLOG---'; grep -Ev '^[[:space:]]*(#|$)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null | grep -Ei 'authpriv|auth\\.|@@?|target|action|queue|rotate' | head -n 20; echo '---LOGROTATE---'; grep -Ev '^[[:space:]]*(#|$)' /etc/logrotate.conf /etc/logrotate.d/* 2>/dev/null | grep -Ei 'rotate|maxage|weekly|daily|monthly' | head -n 20`,
			timeout: defaultCheckTimeout,
			eval:    evalLogRetention,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_backup_recovery", Title: "数据备份与恢复配置", Category: "数据备份恢复",
				Description:  "检查常见备份工具、备份定时任务/定时器、备份目录与配置是否存在。",
				StandardHint: "等保2.0 安全计算环境-数据备份恢复（本地备份、恢复能力）", RiskLevel: "medium", OS: "linux",
			},
			command: `echo '---TOOLS---'; for t in rsync tar borg restic duplicity dump rsnapshot; do command -v "$t" >/dev/null 2>&1 && echo "$t=$(command -v "$t")"; done; echo '---JOBS---'; grep -RHEv '^[[:space:]]*(#|$)' /etc/cron* /etc/systemd/system 2>/dev/null | grep -Ei '(^|[^a-z])(backup|borg|restic|rsync|dump|duplicity)([^a-z]|$)' | head -n 20; echo '---TIMERS---'; systemctl list-timers --all --no-legend 2>/dev/null | grep -Ei '(^|[^a-z])(backup|borg|restic|dump|duplicity)([^a-z]|$)' | head -n 10; echo '---CONF---'; ls -ld /etc/backup /var/backups /backup 2>/dev/null | head -n 10`,
			timeout: defaultCheckTimeout,
			eval:    evalBackupRecovery,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_residual_info", Title: "剩余信息保护（Swap / Core Dump）", Category: "剩余信息保护",
				Description:  "检查交换分区加密情况、core dump 策略与 suid_dumpable 配置。",
				StandardHint: "等保2.0 安全计算环境-剩余信息保护（存储空间释放前清除敏感信息）", RiskLevel: "low", OS: "linux",
			},
			command: `echo '---SWAP---'; swapon --show 2>/dev/null || cat /proc/swaps 2>/dev/null; echo '---CORE---'; cat /proc/sys/kernel/core_pattern 2>/dev/null; echo '---SYSCTL---'; sysctl -n fs.suid_dumpable kernel.core_uses_pid 2>/dev/null; echo '---CRYPT---'; lsblk -o NAME,TYPE,FSTYPE 2>/dev/null | grep -Ei 'swap|crypt' | head -n 10`,
			timeout: defaultCheckTimeout,
			eval:    evalResidualInfo,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_trusted_boot", Title: "可信启动（UEFI Secure Boot / TPM）", Category: "可信验证",
				Description:  "检查 UEFI、Secure Boot、TPM 设备与相关工具，评估可信验证基础条件。",
				StandardHint: "等保2.0 安全计算环境-可信验证（可信根、可信启动链）", RiskLevel: "low", OS: "linux",
			},
			command: `echo '---EFI---'; [ -d /sys/firmware/efi ] && echo 'UEFI=yes' || echo 'UEFI=no'; ls /sys/firmware/efi/efivars 2>/dev/null | grep -Ei 'SecureBoot|SetupMode' | head -n 5; echo '---TPM---'; ls /dev/tpm* 2>/dev/null || echo 'no-tpm-device'; (command -v tpm2_pcrread >/dev/null 2>&1 && echo 'tpm2-tools=installed') || true; echo '---BOOT---'; (command -v mokutil >/dev/null 2>&1 && mokutil --sb-state 2>/dev/null | head -n 2) || true`,
			timeout: defaultCheckTimeout,
			eval:    evalTrustedBoot,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_database_security", Title: "数据库服务与安全配置", Category: "数据库安全",
				Description:  "检测本机 MySQL/MariaDB、PostgreSQL、Redis、MongoDB 服务与关键安全配置（监听、认证、传输加密、审计等）。",
				StandardHint: "等保2.0 安全计算环境-身份鉴别 / 访问控制 / 安全审计 / 数据保密性（数据库安全）", RiskLevel: "high", OS: "linux",
			},
			command: `echo '---SERVICES---'; systemctl list-units --type=service --state=running --no-legend 2>/dev/null | grep -Ei 'mysql|mariadb|postgres|redis|mongod|oracle' | head -n 20; echo '---PROCS---'; ps -eo comm= 2>/dev/null | grep -Ei 'mysqld|mariadbd|postgres|redis-server|mongod|oracle' | sort -u | head -n 20; echo '---MYSQL---'; for f in /etc/mysql/my.cnf /etc/mysql/mysql.conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/my.cnf; do [ -r "$f" ] && echo "# $f" && grep -Ev '^[[:space:]]*(#|$)' "$f" 2>/dev/null | grep -Ei 'bind-address|skip-networking|local-infile|secure_file_priv|sql_mode|require_secure_transport|^[[:space:]]*ssl|tls'; done | head -n 80; echo '---POSTGRES---'; for f in /etc/postgresql/*/main/postgresql.conf /var/lib/pgsql/*/data/postgresql.conf; do [ -r "$f" ] && echo "# $f" && grep -Ev '^[[:space:]]*(#|$)' "$f" 2>/dev/null | grep -Ei 'listen_addresses|^[[:space:]]*ssl[[:space:]]*=|password_encryption|log_connections|log_statement|logging_collector'; done | head -n 60; echo '---PGHBA---'; for f in /etc/postgresql/*/main/pg_hba.conf /var/lib/pgsql/*/data/pg_hba.conf; do [ -r "$f" ] && echo "# $f" && grep -Ev '^[[:space:]]*(#|$)' "$f" 2>/dev/null | head -n 40; done | head -n 100; echo '---REDIS---'; for f in /etc/redis/redis.conf /etc/redis.conf /etc/redis/*.conf; do [ -r "$f" ] && echo "# $f" && grep -Ev '^[[:space:]]*(#|$)' "$f" 2>/dev/null | grep -Ei '^[[:space:]]*(bind|protected-mode|requirepass|rename-command|port|tls-port|tls-cert-file)'; done | head -n 40; echo '---MONGO---'; for f in /etc/mongod.conf /etc/mongodb.conf; do [ -r "$f" ] && echo "# $f" && grep -Ev '^[[:space:]]*(#|$)' "$f" 2>/dev/null | grep -Ei 'bindIp|authorization|tls|security:|net:' | head -n 20; done | head -n 40`,
			timeout: 20 * time.Second,
			eval:    evalDatabaseSecurity,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_web_middleware", Title: "Web 中间件安全配置", Category: "应用与中间件",
				Description:  "检测 Nginx/Apache/Tomcat 配置，核查版本隐藏、目录浏览、管理后台、日志与 TLS 协议配置。",
				StandardHint: "等保2.0 安全计算环境-身份鉴别 / 入侵防范 / 安全审计（Web 中间件安全）", RiskLevel: "medium", OS: "linux",
			},
			command: `echo '---PROCS---'; ps -eo comm=,args= 2>/dev/null | grep -Ei 'nginx|apache2|httpd|tomcat|java' | grep -v grep | head -n 15; echo '---NGINX---'; (command -v nginx >/dev/null 2>&1 && nginx -v 2>&1) || true; for f in /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/*; do [ -r "$f" ] && echo "# $f" && grep -Ev '^[[:space:]]*(#|$)' "$f" 2>/dev/null | grep -Ei 'server_tokens|autoindex|access_log|error_log|ssl_protocols|ssl_ciphers|listen[[:space:]]' | head -n 40; done | head -n 100; echo '---APACHE---'; (command -v apache2 >/dev/null 2>&1 && apache2 -v 2>&1 | head -n 2) || (command -v httpd >/dev/null 2>&1 && httpd -v 2>&1 | head -n 2) || true; for f in /etc/apache2/apache2.conf /etc/apache2/conf-enabled/*.conf /etc/httpd/conf/httpd.conf /etc/httpd/conf.d/*.conf; do [ -r "$f" ] && echo "# $f" && grep -Ev '^[[:space:]]*(#|$)' "$f" 2>/dev/null | grep -Ei 'ServerTokens|ServerSignature|Options|Indexes|CustomLog|ErrorLog|SSLProtocol|TraceEnable' | head -n 30; done | head -n 100; echo '---TOMCAT---'; ps -eo args= 2>/dev/null | grep -i 'catalina' | grep -v grep | head -n 5; for d in /opt/tomcat /usr/local/tomcat /var/lib/tomcat*; do [ -d "$d" ] && echo "# $d" && ls -d "$d"/webapps/manager "$d"/webapps/host-manager "$d"/webapps/docs "$d"/webapps/examples 2>/dev/null; [ -r "$d/conf/server.xml" ] && grep -Ev '^[[:space:]]*(#|$)' "$d/conf/server.xml" | grep -Ei 'Connector|AJP|port=' | head -n 20; done | head -n 60`,
			timeout: 20 * time.Second,
			eval:    evalWebMiddleware,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_container_security", Title: "Docker / 容器运行环境安全", Category: "入侵防范",
				Description:  "检测 Docker 服务、Socket 权限、API TCP 暴露与 rootless/运行用户情况。",
				StandardHint: "等保2.0 安全计算环境-访问控制 / 入侵防范（容器运行环境最小暴露）", RiskLevel: "medium", OS: "linux",
			},
			command: `echo '---DOCKER---'; (command -v docker >/dev/null 2>&1 && docker version --format '{{.Server.Version}}' 2>/dev/null) || echo 'docker-not-found'; systemctl is-active docker 2>/dev/null || true; echo '---SOCKET---'; [ -S /var/run/docker.sock ] && stat -c '%a %U:%G %n' /var/run/docker.sock || echo 'no-docker-sock'; echo '---TCP---'; grep -RHEn 'tcp://|2375|2376' /etc/docker/daemon.json /lib/systemd/system/docker.service /etc/systemd/system/docker.service /etc/systemd/system/docker.service.d 2>/dev/null | head -n 20; echo '---PROC---'; ps -eo user=,comm= 2>/dev/null | grep -E 'dockerd|containerd' | head -n 5`,
			timeout: defaultCheckTimeout,
			eval:    evalContainerSecurity,
		},
	}
}

// ---------- extra Linux evaluators ----------

func evalLoginLockout(output string) (string, string) {
	parts := splitSections(output)
	pam := section(parts, 1)
	conf := section(parts, 2)
	if !strings.Contains(pam, "pam_faillock") && !strings.Contains(pam, "pam_tally") {
		return "warn", "未检测到 PAM 登录失败锁定配置（pam_faillock/pam_tally），建议启用账户锁定策略"
	}
	denyRe := regexp.MustCompile(`(?i)deny\s*=\s*(\d+)`)
	unlockRe := regexp.MustCompile(`(?i)unlock_time\s*=\s*(\d+)`)
	deny := 0
	unlock := 0
	if m := denyRe.FindStringSubmatch(conf + "\n" + pam); m != nil {
		deny, _ = strconv.Atoi(m[1])
	}
	if m := unlockRe.FindStringSubmatch(conf + "\n" + pam); m != nil {
		unlock, _ = strconv.Atoi(m[1])
	}
	var issues []string
	if deny > 5 {
		issues = append(issues, fmt.Sprintf("失败锁定阈值偏高（deny=%d）", deny))
	}
	if unlock > 0 && unlock < 300 {
		issues = append(issues, fmt.Sprintf("锁定时长不足（unlock_time=%ds）", unlock))
	}
	if len(issues) > 0 {
		return "warn", "已启用 PAM 登录失败锁定，但存在不足：" + strings.Join(issues, "、")
	}
	summary := "已启用 PAM 登录失败锁定"
	if deny > 0 {
		summary += fmt.Sprintf("（deny=%d", deny)
		if unlock > 0 {
			summary += fmt.Sprintf("，unlock_time=%ds", unlock)
		}
		summary += "）"
	}
	return "pass", summary
}

func evalSessionTimeout(output string) (string, string) {
	parts := splitSections(output)
	tmoutSection := section(parts, 1)
	sshSection := section(parts, 2)
	umaskSection := section(parts, 3)
	tmout := 0
	if m := regexp.MustCompile(`TMOUT=(\d+)`).FindStringSubmatch(tmoutSection); m != nil {
		tmout, _ = strconv.Atoi(m[1])
	}
	interval := 0
	countMax := 0
	if m := regexp.MustCompile(`(?i)clientaliveinterval\s+(\d+)`).FindStringSubmatch(sshSection); m != nil {
		interval, _ = strconv.Atoi(m[1])
	}
	if m := regexp.MustCompile(`(?i)clientalivecountmax\s+(\d+)`).FindStringSubmatch(sshSection); m != nil {
		countMax, _ = strconv.Atoi(m[1])
	}
	sshTimeout := 0
	if interval > 0 && countMax > 0 {
		sshTimeout = interval * countMax
	}
	var summaryParts []string
	var issues []string
	if tmout > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("TMOUT=%ds", tmout))
		if tmout > 1800 {
			issues = append(issues, "TMOUT 超过 30 分钟")
		}
	}
	if sshTimeout > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("SSH ClientAlive 超时=%ds", sshTimeout))
		if sshTimeout > 1800 {
			issues = append(issues, "SSH 会话超时超过 30 分钟")
		}
	}
	if umaskSection != "" {
		summaryParts = append(summaryParts, "已发现 umask 配置")
	} else {
		summaryParts = append(summaryParts, "未发现显式 umask 配置")
	}
	if tmout == 0 && sshTimeout == 0 {
		return "warn", "未检测到 TMOUT 或 SSH ClientAlive 会话超时配置"
	}
	summary := strings.Join(summaryParts, "；")
	if len(issues) > 0 {
		return "warn", summary + "；存在不足：" + strings.Join(issues, "、")
	}
	return "pass", summary
}

func evalMandatoryAccess(output string) (string, string) {
	parts := splitSections(output)
	selinux := strings.ToLower(section(parts, 1))
	apparmor := strings.ToLower(section(parts, 2))
	policy := section(parts, 3)
	if strings.Contains(selinux, "enforcing") || strings.TrimSpace(selinux) == "1" {
		return "pass", "SELinux 已启用并处于 Enforcing 模式"
	}
	if strings.Contains(selinux, "permissive") {
		return "warn", "SELinux 处于 Permissive 宽容模式，未实际强制访问控制"
	}
	if strings.Contains(apparmor, "y") || strings.Contains(apparmor, "enabled") || strings.Contains(apparmor, "profiles are loaded") {
		return "pass", "AppArmor 已启用"
	}
	msg := "未检测到 SELinux / AppArmor 强制访问控制启用"
	if strings.Contains(strings.ToLower(policy), "selinux=disabled") {
		msg += "（SELinux 配置为 disabled）"
	}
	return "warn", msg
}

func evalMalwareProtection(output string) (string, string) {
	parts := splitSections(output)
	proc := nonEmptyLines(section(parts, 1))
	svc := nonEmptyLines(section(parts, 2))
	pkg := nonEmptyLines(section(parts, 3))
	var active []string
	for _, l := range append(proc, svc...) {
		active = append(active, strings.Fields(l)...)
	}
	if len(active) > 0 {
		sort.Strings(active)
		active = uniqueStrings(active)
		if len(active) > 6 {
			active = active[:6]
		}
		return "pass", "检测到运行中的恶意代码/EDR 防护组件：" + strings.Join(active, "、")
	}
	if len(pkg) > 0 {
		if len(pkg) > 5 {
			pkg = pkg[:5]
		}
		return "warn", "已安装防护软件包但未检测到运行中的防护进程/服务：" + strings.Join(pkg, "、")
	}
	return "warn", "未检测到常见防病毒/HIDS/EDR 防护进程或软件包，建议人工核查"
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func evalFileIntegrity(output string) (string, string) {
	parts := splitSections(output)
	tools := nonEmptyLines(section(parts, 1))
	suid := nonEmptyLines(section(parts, 2))
	ww := nonEmptyLines(section(parts, 3))
	var issues []string
	if len(ww) > 0 {
		show := ww
		if len(show) > 3 {
			show = show[:3]
		}
		issues = append(issues, fmt.Sprintf("发现 %d 个世界可写文件（%s）", len(ww), strings.Join(show, "；")))
	}
	hasTool := false
	for _, l := range tools {
		if strings.Contains(l, "aide-installed") || strings.Contains(l, "tripwire-installed") || strings.Contains(l, "/var/lib/aide") || strings.Contains(l, "/var/lib/tripwire") {
			hasTool = true
			break
		}
	}
	if !hasTool {
		issues = append(issues, "未检测到 AIDE/Tripwire 文件完整性校验配置")
	}
	summary := fmt.Sprintf("SUID/SGID 文件 %d 个，世界可写文件 %d 个", len(suid), len(ww))
	if len(ww) > 0 {
		return "fail", summary + "；" + strings.Join(issues, "；")
	}
	if len(issues) > 0 {
		return "warn", summary + "；" + strings.Join(issues, "；")
	}
	return "pass", summary + "；已检测到文件完整性校验工具"
}

func modeWritableByGroupOrOther(mode string) bool {
	mode = strings.TrimSpace(mode)
	if len(mode) > 3 {
		mode = mode[len(mode)-3:]
	}
	if len(mode) < 3 {
		return false
	}
	return modeGroupWritable(mode) || modeOtherWritable(mode)
}

func modeGroupWritable(mode string) bool {
	mode = strings.TrimSpace(mode)
	if len(mode) > 3 {
		mode = mode[len(mode)-3:]
	}
	if len(mode) < 3 {
		return false
	}
	return mode[1] == '2' || mode[1] == '3' || mode[1] == '6' || mode[1] == '7'
}

func modeOtherWritable(mode string) bool {
	mode = strings.TrimSpace(mode)
	if len(mode) > 3 {
		mode = mode[len(mode)-3:]
	}
	if len(mode) < 3 {
		return false
	}
	return mode[2] == '2' || mode[2] == '3' || mode[2] == '6' || mode[2] == '7'
}

func evalCronSecurity(output string) (string, string) {
	parts := splitSections(output)
	perms := nonEmptyLines(section(parts, 1))
	jobs := nonEmptyLines(section(parts, 2))
	svc := strings.ToLower(strings.TrimSpace(section(parts, 3)))
	var insecure []string
	for _, line := range perms {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		path := fields[len(fields)-1]
		groupWrite := modeGroupWritable(fields[0]) && !strings.HasPrefix(path, "/var/spool/cron") && !strings.HasPrefix(path, "/var/spool/at")
		if modeOtherWritable(fields[0]) || groupWrite {
			insecure = append(insecure, path)
		}
	}
	if len(insecure) > 0 {
		return "warn", fmt.Sprintf("计划任务文件/目录存在组或其他用户可写权限：%s", strings.Join(insecure, "、"))
	}
	summary := fmt.Sprintf("计划任务相关文件权限正常；发现任务条目 %d 行", len(jobs))
	if svc == "active" {
		summary += "；cron 服务运行中"
	}
	return "pass", summary
}

func evalKernelHardening(output string) (string, string) {
	vals := map[int]string{}
	re := regexp.MustCompile(`(?m)^V(\d+)=(.*)$`)
	for _, m := range re.FindAllStringSubmatch(output, -1) {
		idx, _ := strconv.Atoi(m[1])
		vals[idx] = strings.TrimSpace(m[2])
	}
	if len(vals) < 6 {
		return "warn", "未能完整读取内核加固参数（sysctl 不可用或权限不足）"
	}
	var issues []string
	check := func(idx int, name, want string) {
		if v, ok := vals[idx]; ok && v != want {
			issues = append(issues, fmt.Sprintf("%s=%s（建议 %s）", name, v, want))
		}
	}
	check(1, "net.ipv4.ip_forward", "0")
	check(2, "net.ipv4.conf.all.accept_redirects", "0")
	check(3, "net.ipv4.conf.default.accept_redirects", "0")
	check(4, "net.ipv4.conf.all.send_redirects", "0")
	check(5, "net.ipv4.conf.all.accept_source_route", "0")
	check(6, "net.ipv4.tcp_syncookies", "1")
	check(7, "kernel.randomize_va_space", "2")
	check(8, "kernel.dmesg_restrict", "1")
	if v, ok := vals[10]; ok && v != "0" {
		issues = append(issues, fmt.Sprintf("fs.suid_dumpable=%s（建议 0）", v))
	}
	if len(issues) > 0 {
		return "warn", "内核加固参数存在风险：" + strings.Join(issues, "；")
	}
	summary := fmt.Sprintf("内核加固参数基本符合：ip_forward=%s，syncookies=%s，ASLR=%s", vals[1], vals[6], vals[7])
	if v, ok := vals[9]; ok {
		summary += fmt.Sprintf("，ptrace_scope=%s", v)
	}
	return "pass", summary
}

func evalLogRetention(output string) (string, string) {
	parts := splitSections(output)
	journald := section(parts, 1)
	rsyslog := section(parts, 2)
	logrotate := section(parts, 3)
	lowRsyslog := strings.ToLower(rsyslog)
	if strings.Contains(lowRsyslog, "@@") || strings.Contains(lowRsyslog, "target=") || strings.Contains(lowRsyslog, "action(") {
		return "pass", "已配置远程日志转发/集中日志（rsyslog），请结合日志平台留存策略确认不少于 6 个月"
	}
	hasPersistent := strings.Contains(strings.ToLower(journald), "storage=persistent")
	rotateOK := false
	for _, m := range regexp.MustCompile(`(?i)\brotate\s+(\d+)`).FindAllStringSubmatch(logrotate, -1) {
		if n, _ := strconv.Atoi(m[1]); n >= 26 {
			rotateOK = true
		}
	}
	for _, m := range regexp.MustCompile(`(?i)\bmaxage\s+(\d+)`).FindAllStringSubmatch(logrotate, -1) {
		if n, _ := strconv.Atoi(m[1]); n >= 180 {
			rotateOK = true
		}
	}
	if hasPersistent || rotateOK {
		return "pass", "已配置持久化日志或较长日志轮转周期，请确认实际留存不少于 6 个月"
	}
	return "warn", "未检测到远程日志转发或明确的 6 个月日志留存配置，建议核查集中审计与留存策略"
}

func evalBackupRecovery(output string) (string, string) {
	parts := splitSections(output)
	tools := nonEmptyLines(section(parts, 1))
	jobs := section(parts, 2)
	timers := section(parts, 3)
	conf := section(parts, 4)
	var evidence []string
	for _, line := range nonEmptyLines(jobs + "\n" + timers) {
		low := strings.ToLower(line)
		if strings.Contains(low, "dpkg-db-backup") || strings.Contains(low, "man-db") || strings.Contains(low, "mandb") {
			continue
		}
		evidence = append(evidence, line)
	}
	explicitDir := regexp.MustCompile(`(?m)\s(/etc/backup|/backup)\s*$`).MatchString(conf)
	if len(evidence) > 0 || explicitDir {
		return "pass", fmt.Sprintf("检测到备份相关任务/备份目录配置（已发现备份工具 %d 个），请结合实际备份与恢复演练记录复核", len(tools))
	}
	return "warn", "未检测到明确的备份任务、定时器或备份目录配置，需人工核对备份策略、异地备份与恢复记录"
}

func evalResidualInfo(output string) (string, string) {
	parts := splitSections(output)
	swap := nonEmptyLines(section(parts, 1))
	core := strings.TrimSpace(section(parts, 2))
	sysctl := strings.Fields(section(parts, 3))
	crypt := section(parts, 4)
	var issues []string
	hasSwap := false
	for _, line := range swap {
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "name") || strings.HasPrefix(low, "filename") {
			continue
		}
		hasSwap = true
		first := strings.Fields(line)[0]
		if !strings.Contains(first, "/dev/dm-") && !strings.Contains(first, "/dev/mapper/") && !strings.Contains(first, "crypt") {
			issues = append(issues, "检测到 swap 设备但未见加密（"+first+"）")
		}
	}
	if core != "" && !strings.HasPrefix(core, "|") {
		suidDump := "0"
		if len(sysctl) > 0 {
			suidDump = sysctl[0]
		}
		if suidDump != "0" {
			issues = append(issues, "core_pattern 直接写入文件且 fs.suid_dumpable="+suidDump)
		}
	}
	if len(issues) > 0 {
		return "warn", "剩余信息保护存在风险：" + strings.Join(issues, "；")
	}
	summary := "未发现明显剩余信息保护风险"
	if hasSwap {
		summary += "；swap 已启用"
	} else {
		summary += "；未启用 swap"
	}
	if strings.Contains(strings.ToLower(crypt), "crypt") {
		summary += "；检测到加密块设备"
	}
	return "pass", summary
}

func evalTrustedBoot(output string) (string, string) {
	low := strings.ToLower(output)
	if strings.Contains(low, "secureboot enabled") || strings.Contains(low, "secureboot=true") {
		return "pass", "已启用 UEFI Secure Boot"
	}
	hasUEFI := strings.Contains(low, "uefi=yes")
	hasTPM := strings.Contains(low, "/dev/tpm") && !strings.Contains(low, "no-tpm-device")
	if hasUEFI && hasTPM {
		return "info", "检测到 UEFI 与 TPM 设备，建议人工核查 Secure Boot 与可信验证策略"
	}
	if hasUEFI {
		return "info", "检测到 UEFI 启动环境，建议人工核查 Secure Boot 与可信验证策略"
	}
	if hasTPM {
		return "info", "检测到 TPM 设备，建议人工核查可信验证策略"
	}
	return "warn", "未检测到 UEFI Secure Boot 或 TPM 可信根信息，建议人工核查可信验证措施"
}

func evalDatabaseSecurity(output string) (string, string) {
	parts := splitSections(output)
	svc := strings.ToLower(section(parts, 1) + "\n" + section(parts, 2))
	mysql := section(parts, 3)
	postgres := section(parts, 4)
	pgHba := section(parts, 5)
	redis := section(parts, 6)
	mongo := section(parts, 7)
	mysqlRunning := strings.Contains(svc, "mysql") || strings.Contains(svc, "mariadb")
	pgRunning := strings.Contains(svc, "postgres")
	redisRunning := strings.Contains(svc, "redis")
	mongoRunning := strings.Contains(svc, "mongo")
	mysqlFound := mysqlRunning || strings.TrimSpace(mysql) != ""
	pgFound := pgRunning || strings.TrimSpace(postgres) != "" || strings.TrimSpace(pgHba) != ""
	redisFound := redisRunning || strings.TrimSpace(redis) != ""
	mongoFound := mongoRunning || strings.TrimSpace(mongo) != ""
	if !mysqlFound && !pgFound && !redisFound && !mongoFound {
		return "info", "未检测到本机常见数据库服务或配置文件（MySQL/MariaDB/PostgreSQL/Redis/MongoDB）"
	}
	var found []string
	var issues []string
	var critical []string
	if mysqlFound {
		found = append(found, "MySQL/MariaDB")
		if strings.TrimSpace(mysql) == "" {
			issues = append(issues, "MySQL/MariaDB 运行中但未读取到配置文件，建议核查 bind-address、local_infile、sql_mode 与 TLS")
		} else {
			low := strings.ToLower(mysql)
			if regexp.MustCompile(`bind-address\s*=\s*(0\.0\.0\.0|\*|::)`).MatchString(low) {
				issues = append(issues, "MySQL 监听全网卡（bind-address=0.0.0.0）")
			}
			if regexp.MustCompile(`local-infile\s*=\s*(1|on|true)`).MatchString(low) {
				issues = append(issues, "MySQL 启用了 local_infile")
			}
			if regexp.MustCompile(`secure_file_priv\s*=\s*(""|'')`).MatchString(low) {
				issues = append(issues, "MySQL secure_file_priv 为空")
			}
			if !strings.Contains(low, "strict_") && !strings.Contains(low, "sql_mode") {
				issues = append(issues, "未发现 MySQL 严格 sql_mode 配置")
			}
		}
	}
	if pgFound {
		found = append(found, "PostgreSQL")
		lowPg := strings.ToLower(postgres + "\n" + pgHba)
		if strings.TrimSpace(postgres) == "" {
			issues = append(issues, "PostgreSQL 运行中但未读取到 postgresql.conf，建议核查 listen_addresses、SSL 与日志审计")
		} else {
			if regexp.MustCompile(`listen_addresses\s*=\s*['"]?\*`).MatchString(lowPg) {
				issues = append(issues, "PostgreSQL listen_addresses 为 *（监听全网卡）")
			}
			if !regexp.MustCompile(`(?m)^\s*ssl\s*=\s*(on|true|1)`).MatchString(lowPg) {
				issues = append(issues, "PostgreSQL 未显式开启 SSL")
			}
		}
		for _, line := range nonEmptyLines(pgHba) {
			low := strings.ToLower(line)
			if strings.Contains(low, "trust") && !strings.HasPrefix(low, "#") {
				critical = append(critical, "PostgreSQL pg_hba 存在 trust 认证："+line)
			}
			if strings.Contains(low, "0.0.0.0/0") && strings.Contains(low, "md5") {
				issues = append(issues, "PostgreSQL pg_hba 允许任意地址口令认证，请确认网络限制")
			}
		}
	}
	if redisFound {
		found = append(found, "Redis")
		low := strings.ToLower(redis)
		if strings.TrimSpace(redis) == "" {
			critical = append(critical, "Redis 运行中但未读取到配置，需核查是否未设置 requirepass/protected-mode")
		} else {
			if !regexp.MustCompile(`(?m)^\s*requirepass\s+\S+`).MatchString(redis) || regexp.MustCompile(`(?m)^\s*requirepass\s+(""|'')`).MatchString(redis) {
				critical = append(critical, "Redis 未设置有效 requirepass，存在未授权访问风险")
			}
			if regexp.MustCompile(`(?m)^\s*protected-mode\s+no\b`).MatchString(low) {
				critical = append(critical, "Redis protected-mode 为 no")
			}
			if regexp.MustCompile(`(?m)^\s*bind\s+(0\.0\.0\.0|\*)`).MatchString(low) {
				issues = append(issues, "Redis 绑定 0.0.0.0")
			}
		}
	}
	if mongoFound {
		found = append(found, "MongoDB")
		low := strings.ToLower(mongo)
		if strings.TrimSpace(mongo) == "" {
			critical = append(critical, "MongoDB 运行中但未读取到配置，需核查 authorization 与 bindIp")
		} else {
			if !regexp.MustCompile(`(?m)authorization\s*:\s*enabled`).MatchString(low) {
				critical = append(critical, "MongoDB 未启用 security.authorization")
			}
			if regexp.MustCompile(`(?m)bindIp\s*:\s*.*(0\.0\.0\.0|\*)`).MatchString(low) {
				issues = append(issues, "MongoDB bindIp 包含 0.0.0.0")
			}
			if !strings.Contains(low, "tls") && !strings.Contains(low, "ssl") {
				issues = append(issues, "MongoDB 未见 TLS 配置")
			}
		}
	}
	if len(critical) > 0 {
		return "fail", fmt.Sprintf("检测到数据库：%s；高风险：%s", strings.Join(found, "、"), strings.Join(append(critical, issues...), "；"))
	}
	if len(issues) > 0 {
		return "warn", fmt.Sprintf("检测到数据库：%s；需关注：%s", strings.Join(found, "、"), strings.Join(issues, "；"))
	}
	return "pass", fmt.Sprintf("检测到数据库：%s；已读取的关键安全配置未发现明显高风险，请结合账号权限与审计记录复核", strings.Join(found, "、"))
}

func evalWebMiddleware(output string) (string, string) {
	parts := splitSections(output)
	procs := section(parts, 1)
	nginx := section(parts, 2)
	apache := section(parts, 3)
	tomcat := section(parts, 4)
	procLow := strings.ToLower(procs)
	if strings.TrimSpace(procs) == "" && strings.TrimSpace(nginx) == "" && strings.TrimSpace(apache) == "" && strings.TrimSpace(tomcat) == "" {
		return "info", "未检测到常见 Web 中间件进程或配置（Nginx/Apache/Tomcat）"
	}
	var found []string
	var issues []string
	if strings.Contains(procLow, "nginx") || strings.TrimSpace(nginx) != "" {
		found = append(found, "Nginx")
		if strings.TrimSpace(nginx) == "" {
			issues = append(issues, "检测到 Nginx 但未读取到配置")
		} else {
			low := strings.ToLower(nginx)
			if !regexp.MustCompile(`server_tokens\s+off`).MatchString(low) {
				issues = append(issues, "Nginx 未显式设置 server_tokens off（可能泄露版本）")
			}
			if regexp.MustCompile(`autoindex\s+on`).MatchString(low) {
				issues = append(issues, "Nginx 开启了 autoindex 目录浏览")
			}
			if !strings.Contains(low, "access_log") || !strings.Contains(low, "error_log") {
				issues = append(issues, "未完整发现 Nginx access_log/error_log 配置")
			}
			if regexp.MustCompile(`ssl_protocols[^;]*(tlsv1(\.0|\.1)?)([^0-9.]|$)`).MatchString(low) {
				issues = append(issues, "Nginx TLS 配置可能启用 TLS 1.0/1.1")
			}
		}
	}
	if strings.Contains(procLow, "apache") || strings.Contains(procLow, "httpd") || strings.TrimSpace(apache) != "" {
		found = append(found, "Apache")
		if strings.TrimSpace(apache) == "" {
			issues = append(issues, "检测到 Apache 但未读取到配置")
		} else {
			low := strings.ToLower(apache)
			if !regexp.MustCompile(`servertokens\s+(prod|productonly)`).MatchString(low) {
				issues = append(issues, "Apache ServerTokens 未设置为 Prod/ProductOnly")
			}
			if !regexp.MustCompile(`serversignature\s+off`).MatchString(low) {
				issues = append(issues, "Apache ServerSignature 未关闭")
			}
			if regexp.MustCompile(`(?i)options[^\r\n]*indexes`).MatchString(low) && !strings.Contains(low, "-indexes") {
				issues = append(issues, "Apache 可能开启目录索引（Options Indexes）")
			}
			if !strings.Contains(low, "customlog") || !strings.Contains(low, "errorlog") {
				issues = append(issues, "未完整发现 Apache 访问/错误日志配置")
			}
		}
	}
	if strings.Contains(procLow, "catalina") || strings.Contains(procLow, "tomcat") || strings.TrimSpace(tomcat) != "" {
		found = append(found, "Tomcat")
		low := strings.ToLower(tomcat)
		if strings.Contains(low, "webapps/manager") || strings.Contains(low, "webapps/host-manager") {
			issues = append(issues, "Tomcat 存在 manager/host-manager 管理应用，请确认已限制访问或删除")
		}
		if strings.Contains(low, "webapps/docs") || strings.Contains(low, "webapps/examples") {
			issues = append(issues, "Tomcat 存在默认 docs/examples 示例应用")
		}
		if strings.Contains(low, "ajp") {
			issues = append(issues, "Tomcat 存在 AJP 连接器配置，建议禁用或限制来源")
		}
		if strings.TrimSpace(tomcat) == "" {
			issues = append(issues, "检测到 Tomcat/Java 进程但未读取到安装目录配置")
		}
	}
	if len(issues) > 0 {
		return "warn", fmt.Sprintf("检测到 Web 中间件：%s；需关注：%s", strings.Join(found, "、"), strings.Join(issues, "；"))
	}
	return "pass", fmt.Sprintf("检测到 Web 中间件：%s；关键配置未发现明显问题，建议结合版本补丁与站点配置复核", strings.Join(found, "、"))
}

func evalContainerSecurity(output string) (string, string) {
	parts := splitSections(output)
	docker := strings.ToLower(section(parts, 1))
	socket := nonEmptyLines(section(parts, 2))
	tcp := section(parts, 3)
	proc := section(parts, 4)
	if strings.Contains(docker, "docker-not-found") || (strings.TrimSpace(docker) == "" && len(socket) == 0 && !strings.Contains(strings.ToLower(proc), "dockerd")) {
		return "info", "未检测到 Docker 运行环境"
	}
	var issues []string
	var critical []string
	lowTCP := strings.ToLower(tcp)
	if strings.Contains(lowTCP, "tcp://") {
		if strings.Contains(lowTCP, "2375") || !strings.Contains(lowTCP, "tls") {
			critical = append(critical, "Docker API 通过 tcp:// 暴露（2375 或未启用 TLS）")
		} else {
			issues = append(issues, "Docker API 通过 tcp:// 暴露，请确认防火墙与 TLS 客户端认证")
		}
	}
	for _, s := range socket {
		fields := strings.Fields(s)
		if len(fields) >= 3 {
			ownerGroup := fields[1]
			groupWide := modeGroupWritable(fields[0]) && !strings.Contains(ownerGroup, "docker")
			if modeOtherWritable(fields[0]) || groupWide {
				issues = append(issues, "docker.sock 权限过宽："+strings.Join(fields, " "))
			}
		}
	}
	if strings.Contains(strings.ToLower(proc), "root") {
		issues = append(issues, "Docker daemon 以 root 用户运行，建议评估 rootless 或加强宿主机隔离")
	}
	if len(critical) > 0 {
		return "fail", "容器运行环境高风险：" + strings.Join(append(critical, issues...), "；")
	}
	if len(issues) > 0 {
		return "warn", "容器运行环境需关注：" + strings.Join(issues, "；")
	}
	return "pass", "Docker 运行环境未发现明显高风险配置"
}
