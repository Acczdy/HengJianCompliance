// Package asset implements host asset management support and the read-only
// SSH remote assessment engine. Every remote check is drawn from a static
// allowlisted catalog; arbitrary user supplied commands are never executed.
package asset

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"data-security-assessor/internal/model"
)

type checkSpec struct {
	def     model.CheckDefinition
	command string
	timeout time.Duration
	eval    func(output string) (status, summary string)
}

const defaultCheckTimeout = 12 * time.Second

func cloneDefs(specs []checkSpec) []model.CheckDefinition {
	out := make([]model.CheckDefinition, 0, len(specs))
	for _, s := range specs {
		out = append(out, s.def)
	}
	return out
}

// Catalog returns the read-only check definitions available for the given OS.
// Unknown or empty OS values default to linux.
func Catalog(os string) []model.CheckDefinition {
	return cloneDefs(specsForOS(os))
}

func normalizeOS(os string) string {
	switch strings.ToLower(strings.TrimSpace(os)) {
	case "windows", "win":
		return "windows"
	default:
		return "linux"
	}
}

func specsForOS(os string) []checkSpec {
	if normalizeOS(os) == "windows" {
		return windowsCheckSpecs()
	}
	return linuxCheckSpecs()
}

// resolveChecks selects the checks to execute from the allowlisted catalog.
// When ids is empty every check for the OS is returned (catalog order); when
// ids is non-empty only matching IDs are returned.
func resolveChecks(os string, ids []string) []checkSpec {
	specs := specsForOS(os)
	if len(ids) == 0 {
		return specs
	}
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			want[id] = true
		}
	}
	out := make([]checkSpec, 0, len(want))
	for _, s := range specs {
		if want[s.def.ID] {
			out = append(out, s)
		}
	}
	return out
}

func linuxBaseCheckSpecs() []checkSpec {
	return []checkSpec{
		{
			def: model.CheckDefinition{
				ID: "linux_host_info", Title: "主机与操作系统信息", Category: "系统信息",
				Description:  "采集主机名、操作系统版本、内核版本与运行时间，作为远程核查的背景信息。",
				StandardHint: "等保2.0 安全计算环境 / 资产识别", RiskLevel: "info", OS: "linux",
			},
			command: `cat /etc/os-release 2>/dev/null | grep -E '^(PRETTY_NAME|VERSION_ID|ID)=' | head -n 5; echo '---'; uname -srm 2>/dev/null; hostname 2>/dev/null; uptime 2>/dev/null`,
			timeout: defaultCheckTimeout,
			eval:    evalHostInfo,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_password_policy", Title: "口令复杂度与有效期策略", Category: "身份鉴别",
				Description:  "检查 /etc/login.defs、PAM 口令模块与 pwquality 配置中的口令长度、复杂度、有效期与历史策略。",
				StandardHint: "等保2.0 安全计算环境-身份鉴别（口令复杂度、定期更换）", RiskLevel: "medium", OS: "linux",
			},
			command: `grep -E '^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_MIN_LEN|PASS_WARN_AGE|ENCRYPT_METHOD)' /etc/login.defs 2>/dev/null; echo '---PAM---'; grep -hE 'pam_pwquality|pam_cracklib|pam_unix' /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/common-password 2>/dev/null | head -n 20; echo '---PWQUALITY---'; grep -Ev '^\s*(#|$)' /etc/security/pwquality.conf 2>/dev/null | head -n 20`,
			timeout: defaultCheckTimeout,
			eval:    evalPasswordPolicy,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_accounts", Title: "账号与口令状态（UID 0 / 空口令）", Category: "身份鉴别",
				Description:  "核查是否存在 root 以外的 UID 0 账号、/etc/passwd 空口令字段以及 /etc/shadow 空口令账号。",
				StandardHint: "等保2.0 安全计算环境-身份鉴别 / 访问控制（唯一账号、禁止空口令）", RiskLevel: "high", OS: "linux",
			},
			command: `awk -F: '($3==0){print "UID0:"$1":"$7}' /etc/passwd 2>/dev/null; echo '---EMPTYPASS---'; awk -F: '($2==""){print "EMPTYPASS:"$1}' /etc/passwd 2>/dev/null; echo '---SHADOW---'; if [ -r /etc/shadow ]; then awk -F: '($2==""){print "EMPTYSHADOW:"$1}' /etc/shadow 2>/dev/null; else echo "NOACCESS"; fi`,
			timeout: defaultCheckTimeout,
			eval:    evalAccounts,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_ssh_config", Title: "SSH 服务安全配置", Category: "访问控制",
				Description:  "核查 PermitRootLogin、PasswordAuthentication、PermitEmptyPasswords、MaxAuthTries 等 SSH 配置项。",
				StandardHint: "等保2.0 安全计算环境-访问控制 / 身份鉴别（远程管理加固）", RiskLevel: "medium", OS: "linux",
			},
			command: `sshd -T 2>/dev/null | grep -Ei '^(permitrootlogin|passwordauthentication|pubkeyauthentication|permitemptypasswords|maxauthtries|clientaliveinterval|clientalivecountmax) ' | head -n 20; echo '---CONF---'; grep -Ei '^[[:space:]]*(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|PermitEmptyPasswords|MaxAuthTries|ClientAliveInterval|ClientAliveCountMax)' /etc/ssh/sshd_config 2>/dev/null | grep -v '^[[:space:]]*#' | head -n 20`,
			timeout: defaultCheckTimeout,
			eval:    evalSSHConfig,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_audit_logging", Title: "审计与系统日志", Category: "安全审计",
				Description:  "检查 auditd、rsyslog 运行状态及审计规则、日志配置是否存在。",
				StandardHint: "等保2.0 安全计算环境-安全审计（审计记录、日志集中）", RiskLevel: "medium", OS: "linux",
			},
			command: `systemctl is-active rsyslog 2>/dev/null || true; systemctl is-active auditd 2>/dev/null || true; echo '---AUDITD---'; grep -hE '^[[:space:]]*[-]?[wa][[:space:]]' /etc/audit/audit.rules /etc/audit/rules.d/*.rules 2>/dev/null | head -n 3; echo '---RSYSLOG---'; grep -hE '^[[:space:]]*[^#].*(\*\.\*|authpriv|auth\.)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null | head -n 3`,
			timeout: defaultCheckTimeout,
			eval:    evalAuditLogging,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_firewall", Title: "防火墙与访问控制", Category: "访问控制",
				Description:  "检查 firewalld/ufw/iptables/nftables 的运行状态与基础访问控制规则。",
				StandardHint: "等保2.0 安全区域边界-访问控制 / 安全计算环境-入侵防范", RiskLevel: "high", OS: "linux",
			},
			command: `for s in firewalld ufw iptables nftables; do printf '%s=' "$s"; systemctl is-active "$s" 2>/dev/null || true; done; echo '---IPT---'; (iptables -S 2>/dev/null || nft list ruleset 2>/dev/null) | head -n 30`,
			timeout: defaultCheckTimeout,
			eval:    evalFirewall,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_ntp_sync", Title: "时间同步（NTP / chrony）", Category: "安全审计",
				Description:  "检查 NTP/chrony 时间同步配置与当前同步状态。",
				StandardHint: "等保2.0 安全计算环境-安全审计（时间戳一致）", RiskLevel: "low", OS: "linux",
			},
			command: `timedatectl show -p NTPSynchronized -p NTP 2>/dev/null; timedatectl status 2>/dev/null | grep -Ei 'synchronized|NTP service'; echo '---CONF---'; grep -hE '^[[:space:]]*(server|pool)[[:space:]]+' /etc/chrony.conf /etc/chrony/chrony.conf /etc/ntp.conf 2>/dev/null | head -n 5; echo '---STATUS---'; chronyc tracking 2>/dev/null | head -n 3 || true; ntpq -p 2>/dev/null | head -n 5 || true`,
			timeout: defaultCheckTimeout,
			eval:    evalNTPSync,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_os_patch", Title: "操作系统版本与补丁", Category: "入侵防范",
				Description:  "识别操作系统版本、内核版本与已安装内核包，提示停服或版本过旧风险，供人工复核补丁状态。",
				StandardHint: "等保2.0 安全计算环境-入侵防范（及时修补漏洞）", RiskLevel: "medium", OS: "linux",
			},
			command: `grep -E '^(PRETTY_NAME|VERSION_ID|ID)=' /etc/os-release 2>/dev/null; uname -r 2>/dev/null; echo '---KERNELS---'; (rpm -q kernel 2>/dev/null | tail -n 5) || (dpkg -l 2>/dev/null | awk '/^ii[[:space:]]+linux-image/{print $2" "$3}' | tail -n 5) || true; echo '---LAST---'; rpm -qa --last 2>/dev/null | head -n 3 || true`,
			timeout: defaultCheckTimeout,
			eval:    evalOSPatch,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_disk_encryption", Title: "存储与磁盘加密情况", Category: "数据保密性",
				Description:  "检查块设备与文件系统类型，识别 LUKS/dm-crypt 加密卷并列出挂载情况。",
				StandardHint: "等保2.0 安全计算环境-数据保密性（存储加密）", RiskLevel: "medium", OS: "linux",
			},
			command: `lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT 2>/dev/null | head -n 30; echo '---CRYPT---'; (blkid 2>/dev/null | grep -Ei 'crypto_LUKS' || true); echo '---MOUNT---'; df -hT 2>/dev/null | grep -Ev 'tmpfs|devtmpfs|overlay' | head -n 20`,
			timeout: defaultCheckTimeout,
			eval:    evalDiskEncryption,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_listening_ports", Title: "监听端口与服务暴露面", Category: "入侵防范",
				Description:  "列出本机监听端口，标记对全网卡开放的高风险服务端口。",
				StandardHint: "等保2.0 安全计算环境-入侵防范 / 安全区域边界-访问控制（最小服务）", RiskLevel: "medium", OS: "linux",
			},
			command: `(ss -lntup 2>/dev/null || netstat -lntup 2>/dev/null) | head -n 40`,
			timeout: defaultCheckTimeout,
			eval:    evalListeningPorts,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_key_file_perms", Title: "关键文件与密钥权限", Category: "访问控制",
				Description:  "检查 /etc/shadow、/etc/gshadow、sshd_config、SSH 主机密钥与 authorized_keys 的文件权限。",
				StandardHint: "等保2.0 安全计算环境-访问控制（重要文件最小权限）", RiskLevel: "medium", OS: "linux",
			},
			command: `for f in /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/ssh/sshd_config; do if [ -e "$f" ]; then stat -c '%a %U:%G %n' "$f" 2>/dev/null; fi; done; echo '---KEYS---'; for f in /etc/ssh/ssh_host_*_key /root/.ssh/authorized_keys; do if [ -e "$f" ]; then stat -c '%a %U:%G %n' "$f" 2>/dev/null; fi; done`,
			timeout: defaultCheckTimeout,
			eval:    evalKeyFilePerms,
		},
		{
			def: model.CheckDefinition{
				ID: "linux_sudo_nopasswd", Title: "免密 sudo（NOPASSWD）配置", Category: "访问控制",
				Description:  "检查 sudoers 中是否存在 NOPASSWD 免密提权配置，重点标记 NOPASSWD: ALL。",
				StandardHint: "等保2.0 安全计算环境-访问控制（最小权限、特权账号管理）", RiskLevel: "high", OS: "linux",
			},
			command: `if [ -r /etc/sudoers ]; then grep -RHnE '^[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -n 20; else echo 'NOACCESS'; fi`,
			timeout: defaultCheckTimeout,
			eval:    evalSudoNopasswd,
		},
	}
}

func linuxCheckSpecs() []checkSpec {
	return append(linuxBaseCheckSpecs(), linuxExtraCheckSpecs()...)
}

func windowsCheckSpecs() []checkSpec {
	return append(windowsBaseCheckSpecs(), windowsExtraCheckSpecs()...)
}

func winPS(script string) string {
	encoded := utf16.Encode([]rune(script))
	raw := make([]byte, len(encoded)*2)
	for i, r := range encoded {
		raw[i*2] = byte(r)
		raw[i*2+1] = byte(r >> 8)
	}
	return "powershell -NoProfile -NonInteractive -EncodedCommand " + base64.StdEncoding.EncodeToString(raw)
}

func windowsBaseCheckSpecs() []checkSpec {
	return []checkSpec{
		{
			def: model.CheckDefinition{
				ID: "win_os_info", Title: "Windows 系统信息", Category: "系统信息",
				Description:  "采集 Windows 版本、构建号等基础信息。",
				StandardHint: "等保2.0 安全计算环境 / 资产识别", RiskLevel: "info", OS: "windows",
			},
			command: winPS(`Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber | Format-List | Out-String`),
			timeout: defaultCheckTimeout,
			eval:    evalWinOSInfo,
		},
		{
			def: model.CheckDefinition{
				ID: "win_password_policy", Title: "Windows 口令策略", Category: "身份鉴别",
				Description:  "通过 net accounts 读取最小口令长度、最长使用期限与口令历史。",
				StandardHint: "等保2.0 安全计算环境-身份鉴别（口令复杂度、定期更换）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`net accounts`),
			timeout: defaultCheckTimeout,
			eval:    evalWinPasswordPolicy,
		},
		{
			def: model.CheckDefinition{
				ID: "win_firewall", Title: "Windows 防火墙状态", Category: "访问控制",
				Description:  "检查 Domain/Private/Public 三个防火墙配置文件是否启用。",
				StandardHint: "等保2.0 安全区域边界-访问控制 / 安全计算环境-入侵防范", RiskLevel: "high", OS: "windows",
			},
			command: winPS(`Get-NetFirewallProfile | Select-Object Name,Enabled | Format-Table -AutoSize | Out-String`),
			timeout: defaultCheckTimeout,
			eval:    evalWinFirewall,
		},
		{
			def: model.CheckDefinition{
				ID: "win_hotfix", Title: "Windows 最近补丁", Category: "入侵防范",
				Description:  "列出最近安装的 5 个系统补丁，供人工复核补丁更新情况。",
				StandardHint: "等保2.0 安全计算环境-入侵防范（及时修补漏洞）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID,InstalledOn | Format-Table -AutoSize | Out-String`),
			timeout: defaultCheckTimeout,
			eval:    evalWinHotfix,
		},
		{
			def: model.CheckDefinition{
				ID: "win_local_admins", Title: "Windows 管理员组成员", Category: "访问控制",
				Description:  "列出本机 Administrators 组成员，供人工复核是否遵循最小权限。",
				StandardHint: "等保2.0 安全计算环境-访问控制（特权账号管理）", RiskLevel: "medium", OS: "windows",
			},
			command: winPS(`Get-LocalGroupMember -SID S-1-5-32-544 | Select-Object -ExpandProperty Name`),
			timeout: defaultCheckTimeout,
			eval:    evalWinLocalAdmins,
		},
	}
}

// ---------- evaluators ----------

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

var sectionMarkerRe = regexp.MustCompile(`(?m)^\s*---[A-Za-z0-9_]*---\s*$`)

// splitSections splits command output on lines that consist solely of a
// "---NAME---" (or plain "---") marker emitted by the catalog commands.
func splitSections(output string) []string {
	output = strings.ReplaceAll(output, "\r\n", "\n")
	locs := sectionMarkerRe.FindAllStringIndex(output, -1)
	if len(locs) == 0 {
		return []string{strings.TrimSpace(output)}
	}
	parts := make([]string, 0, len(locs)+1)
	prev := 0
	for _, loc := range locs {
		parts = append(parts, strings.TrimSpace(output[prev:loc[0]]))
		prev = loc[1]
	}
	parts = append(parts, strings.TrimSpace(output[prev:]))
	return parts
}

func section(parts []string, idx int) string {
	if idx >= 0 && idx < len(parts) {
		return parts[idx]
	}
	return ""
}

func evalHostInfo(output string) (string, string) {
	parts := splitSections(output)
	var osName, kernel string
	for _, line := range nonEmptyLines(section(parts, 0)) {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			osName = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	rest := nonEmptyLines(section(parts, 1))
	for _, line := range rest {
		if strings.HasPrefix(line, "Linux ") || strings.HasPrefix(line, "Darwin ") {
			kernel = line
			break
		}
	}
	if kernel == "" && len(rest) > 0 {
		kernel = rest[0]
	}
	if osName == "" && kernel == "" {
		return "warn", "未能获取主机与操作系统信息（可能缺少 /etc/os-release 或权限不足）"
	}
	if osName == "" {
		osName = "未知发行版"
	}
	if kernel == "" {
		kernel = "未知内核"
	}
	summary := fmt.Sprintf("操作系统：%s；内核：%s", osName, kernel)
	if len(rest) > 2 {
		summary += "；已采集主机名与运行时间信息"
	}
	return "info", summary
}

var (
	reMinLenPAM = regexp.MustCompile(`(?i)(?:minlen\s*=\s*|minlen\s+)(\d+)`)
	reMinLenQ   = regexp.MustCompile(`(?i)^minlen\s*=\s*(\d+)`)
	reComplex   = regexp.MustCompile(`(?i)(pam_pwquality|pam_cracklib|minclass|dcredit|ucredit|lcredit|ocredit|require_uppercase|require_lowercase|require_digit|require_special)`)
	reRemember  = regexp.MustCompile(`(?i)(remember\s*=|password\s+requisite\s+pam_pwhistory|pam_unix\.so.*remember)`)
)

func evalPasswordPolicy(output string) (string, string) {
	parts := splitSections(output)
	loginDefs := nonEmptyLines(section(parts, 0))
	pam := section(parts, 1)
	pwq := section(parts, 2)

	maxDays := 0
	passMinLen := 0
	encrypt := ""
	for _, line := range loginDefs {
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			kv = strings.Fields(line)
			if len(kv) < 2 {
				continue
			}
		}
		key := strings.ToUpper(strings.TrimSpace(kv[0]))
		val := strings.TrimSpace(kv[len(kv)-1])
		switch key {
		case "PASS_MAX_DAYS":
			maxDays, _ = strconv.Atoi(val)
		case "PASS_MIN_LEN":
			passMinLen, _ = strconv.Atoi(val)
		case "ENCRYPT_METHOD":
			encrypt = val
		}
	}
	minLen := passMinLen
	if m := reMinLenPAM.FindStringSubmatch(pam); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n > minLen {
			minLen = n
		}
	}
	for _, line := range nonEmptyLines(pwq) {
		if m := reMinLenQ.FindStringSubmatch(line); len(m) == 2 {
			if n, err := strconv.Atoi(m[1]); err == nil && n > minLen {
				minLen = n
			}
		}
	}
	complexOK := reComplex.MatchString(pam) || reComplex.MatchString(pwq)
	rememberOK := reRemember.MatchString(pam) || reRemember.MatchString(pwq)

	var missing []string
	if maxDays <= 0 || maxDays > 90 {
		missing = append(missing, "口令最长有效期未设置或超过 90 天")
	}
	if minLen < 8 {
		missing = append(missing, "口令最小长度不足 8 位")
	}
	if !complexOK {
		missing = append(missing, "未检测到口令复杂度要求")
	}
	if len(missing) == 0 {
		summary := fmt.Sprintf("口令策略配置较完整：最长有效期 %d 天，最小长度 %d 位，已启用复杂度要求", maxDays, minLen)
		if rememberOK {
			summary += "与口令历史限制"
		}
		if encrypt != "" {
			summary += "；加密方式：" + encrypt
		}
		return "pass", summary
	}
	if maxDays > 0 || minLen > 0 || complexOK || encrypt != "" {
		return "warn", "口令策略存在不足：" + strings.Join(missing, "；")
	}
	return "fail", "未检测到有效的口令复杂度、长度或有效期策略配置（可能未配置或无法读取配置文件）"
}

func evalAccounts(output string) (string, string) {
	parts := splitSections(output)
	var uid0, emptyPass, emptyShadow []string
	noAccess := false
	for _, line := range nonEmptyLines(section(parts, 0)) {
		if strings.HasPrefix(line, "UID0:") {
			rest := strings.TrimPrefix(line, "UID0:")
			name := strings.SplitN(rest, ":", 2)[0]
			if name != "" && name != "root" {
				uid0 = append(uid0, name)
			}
		}
	}
	for _, line := range nonEmptyLines(section(parts, 1)) {
		if strings.HasPrefix(line, "EMPTYPASS:") {
			emptyPass = append(emptyPass, strings.TrimPrefix(line, "EMPTYPASS:"))
		}
	}
	for _, line := range nonEmptyLines(section(parts, 2)) {
		switch {
		case line == "NOACCESS":
			noAccess = true
		case strings.HasPrefix(line, "EMPTYSHADOW:"):
			emptyShadow = append(emptyShadow, strings.TrimPrefix(line, "EMPTYSHADOW:"))
		}
	}
	if len(emptyPass) > 0 || len(emptyShadow) > 0 {
		names := append(append([]string{}, emptyPass...), emptyShadow...)
		return "fail", "发现空口令账号：" + strings.Join(names, "、") + "，应立即禁用或设置强口令"
	}
	if len(uid0) > 0 {
		return "fail", "发现 root 之外的 UID 0 特权账号：" + strings.Join(uid0, "、") + "，应核查并收回权限"
	}
	if noAccess {
		return "warn", "未发现异常 UID 0 或空口令账号，但当前账号无法读取 /etc/shadow，空口令核查不完整"
	}
	return "pass", "仅 root 拥有 UID 0 权限，未发现空口令账号"
}

func evalSSHConfig(output string) (string, string) {
	parts := splitSections(output)
	settings := map[string]string{}
	parse := func(text string) {
		for _, line := range nonEmptyLines(text) {
			if strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(strings.ToLower(line))
			if len(fields) >= 2 {
				key := fields[0]
				if _, exists := settings[key]; !exists {
					settings[key] = fields[1]
				}
			}
		}
	}
	parse(section(parts, 0))
	parse(section(parts, 1))
	if len(settings) == 0 {
		return "warn", "未能读取 sshd 有效配置（可能未安装 sshd 或当前账号权限不足）"
	}
	if v := settings["permitemptypasswords"]; v == "yes" {
		return "fail", "SSH 允许空口令登录（PermitEmptyPasswords yes），应关闭该配置"
	}
	var risks []string
	if v := settings["permitrootlogin"]; v == "yes" {
		risks = append(risks, "允许 root 直接登录（PermitRootLogin yes）")
	}
	if v := settings["passwordauthentication"]; v == "yes" {
		risks = append(risks, "启用口令认证（PasswordAuthentication yes）")
	}
	if v := settings["maxauthtries"]; v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 4 {
			risks = append(risks, fmt.Sprintf("最大认证尝试次数偏高（MaxAuthTries %d）", n))
		}
	}
	if len(risks) > 0 {
		return "warn", "SSH 配置存在风险项：" + strings.Join(risks, "；")
	}
	return "pass", fmt.Sprintf("SSH 配置加固较好：PermitRootLogin=%s，PasswordAuthentication=%s，PermitEmptyPasswords=%s",
		valueOr(settings["permitrootlogin"], "默认"), valueOr(settings["passwordauthentication"], "默认"), valueOr(settings["permitemptypasswords"], "默认"))
}

func valueOr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func evalAuditLogging(output string) (string, string) {
	parts := splitSections(output)
	pre := nonEmptyLines(section(parts, 0))
	auditConf := nonEmptyLines(section(parts, 1))
	rsyslogConf := nonEmptyLines(section(parts, 2))

	rsyslogActive, auditdActive := false, false
	for i, line := range pre {
		state := strings.ToLower(strings.TrimSpace(line))
		isActive := state == "active"
		if i == 0 && isActive {
			rsyslogActive = true
		} else if i == 1 && isActive {
			auditdActive = true
		}
		// Some systems omit a unit and print nothing; detect by keyword too.
		if strings.Contains(state, "rsyslog") && strings.Contains(state, "active") {
			rsyslogActive = true
		}
		if strings.Contains(state, "auditd") && strings.Contains(state, "active") {
			auditdActive = true
		}
	}
	auditOK := auditdActive || len(auditConf) > 0
	logOK := rsyslogActive || len(rsyslogConf) > 0
	switch {
	case auditOK && logOK:
		return "pass", fmt.Sprintf("审计与日志服务配置正常：auditd=%s，审计规则=%d 条；rsyslog=%s，日志配置=%d 条",
			activeLabel(auditdActive), len(auditConf), activeLabel(rsyslogActive), len(rsyslogConf))
	case auditOK || logOK:
		return "warn", fmt.Sprintf("仅检测到部分审计/日志配置：auditd=%s（规则 %d 条），rsyslog=%s（配置 %d 条），建议补齐",
			activeLabel(auditdActive), len(auditConf), activeLabel(rsyslogActive), len(rsyslogConf))
	default:
		return "fail", "未检测到运行中的 auditd / rsyslog，也未发现审计规则与日志配置"
	}
}

func activeLabel(active bool) string {
	if active {
		return "运行中"
	}
	return "未运行"
}

func evalFirewall(output string) (string, string) {
	parts := splitSections(output)
	pre := nonEmptyLines(section(parts, 0))
	var active []string
	for _, line := range pre {
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		name := strings.TrimSpace(kv[0])
		state := strings.TrimSpace(kv[1])
		if state == "active" {
			active = append(active, name)
		}
	}
	if len(active) > 0 {
		return "pass", "检测到防火墙服务运行中：" + strings.Join(active, "、")
	}
	rules := nonEmptyLines(section(parts, 1))
	if len(rules) == 0 {
		return "warn", "未能确认防火墙状态（防火墙服务未运行，且无法读取 iptables/nftables 规则，可能需要 root 权限）"
	}
	joined := strings.Join(rules, "\n")
	if strings.Contains(strings.ToLower(joined), "permission denied") || strings.Contains(strings.ToLower(joined), "operation not permitted") {
		return "warn", "未能读取 iptables/nftables 规则（权限不足），需人工确认防火墙配置"
	}
	hasRules := false
	hasDropPolicy := false
	for _, line := range rules {
		if strings.HasPrefix(line, "-A ") || strings.HasPrefix(line, "chain ") || strings.Contains(line, "rule ") {
			hasRules = true
		}
		if strings.HasPrefix(line, "-P ") && (strings.Contains(strings.ToUpper(line), "DROP") || strings.Contains(strings.ToUpper(line), "REJECT")) {
			hasDropPolicy = true
		}
	}
	if hasRules {
		return "pass", "未检测到运行中的防火墙服务，但检测到 iptables/nftables 访问控制规则，请结合业务确认"
	}
	if hasDropPolicy {
		return "warn", "防火墙服务未运行，但默认策略为 DROP/REJECT，建议启用防火墙服务以便统一管理"
	}
	return "fail", "未检测到运行中的防火墙服务或有效访问控制规则，iptables 默认策略为 ACCEPT，存在暴露面风险"
}

func evalNTPSync(output string) (string, string) {
	parts := splitSections(output)
	pre := strings.ToLower(section(parts, 0))
	conf := nonEmptyLines(section(parts, 1))
	status := section(parts, 2)
	synced := strings.Contains(pre, "ntpsynchronized=yes") || strings.Contains(pre, "system clock synchronized: yes")
	if strings.Contains(pre, "ntpsynchronized=no") || strings.Contains(pre, "system clock synchronized: no") {
		if !strings.Contains(pre, "ntpsynchronized=yes") {
			synced = false
		}
	}
	if strings.Contains(strings.ToLower(status), "leap status") && strings.Contains(strings.ToLower(status), "normal") {
		synced = true
	}
	if synced {
		return "pass", "时间同步已启用且系统时钟处于同步状态"
	}
	if len(conf) > 0 {
		return "warn", fmt.Sprintf("已配置 NTP/chrony 时间源（%d 条配置），但无法确认当前同步状态", len(conf))
	}
	return "fail", "未检测到时间同步（NTP/chrony）配置或同步状态，可能存在时间偏差风险"
}

var (
	reUbuntuOld = regexp.MustCompile(`(?i)ubuntu\s+(?:1[0-9]|20)\.\d+`)
	reCentOSOld = regexp.MustCompile(`(?i)centos(?:\s+linux)?\s*(?:release\s*)?[678]\b`)
	reDebianOld = regexp.MustCompile(`(?i)debian(?:\s+gnu/linux)?\s*(?:9|10)\b`)
	reRHELOld   = regexp.MustCompile(`(?i)(?:red hat enterprise linux|rhel)\s*(?:server\s*)?[678]\b`)
	reSLESOld   = regexp.MustCompile(`(?i)sles\s*(?:11|12)\b`)
)

func evalOSPatch(output string) (string, string) {
	parts := splitSections(output)
	osLines := nonEmptyLines(section(parts, 0))
	osName := ""
	versionID := ""
	for _, line := range osLines {
		switch {
		case strings.HasPrefix(line, "PRETTY_NAME="):
			osName = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		case strings.HasPrefix(line, "VERSION_ID="):
			versionID = strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), `"`)
		}
	}
	kernel := strings.TrimSpace(firstLine(section(parts, 1)))
	// splitSections splits at every '---', so uname -r lands in parts[1].
	combined := osName + " " + versionID
	outdated := reUbuntuOld.MatchString(combined) || reCentOSOld.MatchString(combined) || reDebianOld.MatchString(combined) || reRHELOld.MatchString(combined) || reSLESOld.MatchString(combined)
	if osName == "" && versionID == "" && kernel == "" {
		return "info", "未能识别操作系统版本与内核信息，建议人工核查补丁状态"
	}
	label := strings.TrimSpace(osName + " " + versionID)
	if label == "" {
		label = "未知发行版"
	}
	if outdated {
		return "warn", fmt.Sprintf("操作系统版本可能已停止维护或过于陈旧（%s），建议评估升级与补丁支持；内核：%s", label, valueOr(kernel, "未知"))
	}
	return "pass", fmt.Sprintf("操作系统：%s；内核：%s。未发现明显的停服版本特征，建议结合发行版支持周期复核补丁状态", label, valueOr(kernel, "未知"))
}

func firstLine(s string) string {
	lines := nonEmptyLines(s)
	if len(lines) == 0 {
		return ""
	}
	return lines[0]
}

func evalDiskEncryption(output string) (string, string) {
	parts := splitSections(output)
	lsblkOut := strings.ToLower(section(parts, 0))
	cryptOut := strings.ToLower(section(parts, 1))
	if strings.Contains(cryptOut, "crypto_luks") || strings.Contains(lsblkOut, "crypto_luks") || strings.Contains(lsblkOut, "luks") || strings.Contains(lsblkOut, " crypt ") {
		return "pass", "检测到块设备加密（LUKS/dm-crypt），存储加密措施已部署"
	}
	if len(nonEmptyLines(section(parts, 0))) == 0 && len(nonEmptyLines(section(parts, 1))) == 0 {
		return "warn", "未能获取块设备与文件系统信息（可能需要 root 权限或缺少 lsblk/blkid）"
	}
	return "warn", "未检测到 LUKS/dm-crypt 块设备加密，请结合数据分类分级确认存储加密要求是否满足（如采用应用层加密或云盘加密需另行提供证据）"
}

func parseListenEntry(line string) (port, local string, ok bool) {
	for _, f := range strings.Fields(line) {
		i := strings.LastIndex(f, ":")
		if i <= 0 || i == len(f)-1 {
			continue
		}
		p := f[i+1:]
		if _, err := strconv.Atoi(p); err != nil {
			continue
		}
		return p, f, true
	}
	return "", "", false
}

func isExposedListenAddr(addr string) bool {
	host := addr
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		host = addr[:i]
	}
	host = strings.Trim(host, "[]")
	switch host {
	case "0.0.0.0", "::", "*", "":
		return true
	}
	return false
}

func evalListeningPorts(output string) (string, string) {
	lines := nonEmptyLines(output)
	var entries []string
	seen := map[string]bool{}
	risky := map[string]bool{
		"21": true, "23": true, "25": true, "135": true, "139": true, "445": true,
		"1433": true, "1521": true, "2375": true, "3306": true, "3389": true,
		"5432": true, "6379": true, "9200": true, "11211": true, "27017": true,
	}
	var riskyExposed []string
	for _, line := range lines {
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "netid") || strings.HasPrefix(low, "active internet") || strings.HasPrefix(low, "proto") || strings.HasPrefix(low, "state") {
			continue
		}
		if !strings.Contains(low, "listen") && !strings.Contains(low, "unconn") {
			continue
		}
		port, local, ok := parseListenEntry(line)
		if !ok {
			continue
		}
		if !seen[port] {
			seen[port] = true
			entries = append(entries, port)
		}
		if isExposedListenAddr(local) && risky[port] {
			dup := false
			for _, r := range riskyExposed {
				if r == port {
					dup = true
					break
				}
			}
			if !dup {
				riskyExposed = append(riskyExposed, port)
			}
		}
	}
	if len(entries) == 0 {
		return "warn", "未能获取监听端口信息（ss/netstat 不可用或权限不足）"
	}
	sort.SliceStable(riskyExposed, func(i, j int) bool {
		a, _ := strconv.Atoi(riskyExposed[i])
		b, _ := strconv.Atoi(riskyExposed[j])
		return a < b
	})
	if len(riskyExposed) > 0 {
		return "warn", fmt.Sprintf("检测到对全网卡监听的高风险服务端口：%s；共发现 %d 个监听端口，请确认访问控制措施", strings.Join(riskyExposed, "、"), len(entries))
	}
	show := entries
	if len(show) > 12 {
		show = show[:12]
	}
	return "pass", fmt.Sprintf("未发现对全网卡监听的高风险端口；共发现 %d 个监听端口（%s）", len(entries), strings.Join(show, "、"))
}
func evalKeyFilePerms(output string) (string, string) {
	parts := splitSections(output)
	var insec []string
	checked := 0
	check := func(text string) {
		for _, line := range nonEmptyLines(text) {
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			mode := fields[0]
			path := fields[len(fields)-1]
			// Normalize to the last 3 octal digits.
			if len(mode) > 3 {
				mode = mode[len(mode)-3:]
			}
			for len(mode) < 3 {
				mode = "0" + mode
			}
			checked++
			other := mode[2]
			group := mode[1]
			base := path
			if idx := strings.LastIndex(path, "/"); idx >= 0 {
				base = path[idx+1:]
			}
			switch {
			case base == "shadow" || base == "gshadow":
				if other != '0' {
					insec = append(insec, fmt.Sprintf("%s=%s（其他用户可访问）", path, mode))
				}
			case strings.Contains(path, "ssh_host_") || strings.HasSuffix(base, "authorized_keys") || strings.HasSuffix(base, "id_rsa") || strings.HasSuffix(base, "id_ed25519"):
				if group != '0' || other != '0' {
					insec = append(insec, fmt.Sprintf("%s=%s（同组或其他用户可访问）", path, mode))
				}
			default:
				if writeBit(group) || writeBit(other) {
					insec = append(insec, fmt.Sprintf("%s=%s（组或其他用户可写）", path, mode))
				}
			}
		}
	}
	check(section(parts, 0))
	check(section(parts, 1))
	if checked == 0 {
		return "warn", "未能获取关键文件权限信息（文件不存在或权限不足）"
	}
	if len(insec) > 0 {
		if len(insec) > 5 {
			insec = append(insec[:5], "等")
		}
		return "fail", "存在权限过宽的关键文件：" + strings.Join(insec, "；")
	}
	return "pass", fmt.Sprintf("已检查 %d 个关键系统文件与 SSH 密钥文件，权限符合最小权限要求", checked)
}

func writeBit(octalDigit byte) bool {
	return octalDigit == '2' || octalDigit == '3' || octalDigit == '6' || octalDigit == '7'
}

func evalSudoNopasswd(output string) (string, string) {
	text := strings.TrimSpace(output)
	if text == "" {
		return "pass", "未发现 NOPASSWD 免密 sudo 配置"
	}
	if strings.Contains(text, "NOACCESS") {
		return "warn", "无法读取 /etc/sudoers（当前账号权限不足），建议人工核查 NOPASSWD 免密配置"
	}
	lines := nonEmptyLines(text)
	var broad []string
	for _, line := range lines {
		compact := strings.ToUpper(strings.ReplaceAll(line, " ", ""))
		if strings.Contains(compact, "NOPASSWD:ALL") {
			broad = append(broad, line)
		}
	}
	if len(broad) > 0 {
		return "fail", "存在范围过大的免密 sudo 配置（NOPASSWD: ALL），建议收窄授权范围并要求认证"
	}
	show := lines
	if len(show) > 3 {
		show = show[:3]
	}
	return "warn", fmt.Sprintf("存在 %d 处 NOPASSWD 免密 sudo 配置，请确认必要性：%s", len(lines), strings.Join(show, "；"))
}

// ---------- Windows evaluators ----------

func evalWinOSInfo(output string) (string, string) {
	lines := nonEmptyLines(output)
	if len(lines) == 0 {
		return "warn", "未能获取 Windows 系统信息（PowerShell 不可用或权限不足）"
	}
	var vals []string
	for _, line := range lines {
		if strings.Contains(line, "Caption") || strings.Contains(line, "Version") || strings.Contains(line, "BuildNumber") {
			vals = append(vals, strings.Join(strings.Fields(line), " "))
		}
	}
	if len(vals) == 0 {
		vals = lines
	}
	if len(vals) > 4 {
		vals = vals[:4]
	}
	return "info", "Windows 系统信息：" + strings.Join(vals, "；")
}

var (
	reWinMinLen      = regexp.MustCompile(`(?i)(?:minimum password length|密码长度最小值|密码最短长度|最小密码长度)\s*[:：]?\s*(\d+)`)
	reWinMaxAge      = regexp.MustCompile(`(?i)(?:maximum password age[^\n:：]*|密码最长使用期限|密码最长有效期|密码期限)\s*[:：]?\s*(\d+)`)
	reWinMaxAgeNever = regexp.MustCompile(`(?i)(?:maximum password age[^\n:：]*|密码最长使用期限|密码最长有效期|密码期限)\s*[:：]?\s*(?:Never|Unlimited|从不|无限制|永不过期)`)
	reWinHist        = regexp.MustCompile(`(?i)(?:password history length|密码历史记录|强制密码历史)\s*[:：]?\s*(\d+)`)
)

func evalWinPasswordPolicy(output string) (string, string) {
	minLen := reWinMinLen.FindStringSubmatch(output)
	maxAge := reWinMaxAge.FindStringSubmatch(output)
	maxAgeNever := reWinMaxAgeNever.MatchString(output)
	hist := reWinHist.FindStringSubmatch(output)
	if minLen == nil && maxAge == nil && !maxAgeNever {
		return "warn", "未能解析 Windows 口令策略输出（可能为权限不足），建议人工核查"
	}
	summary := "Windows 口令策略："
	var issues []string
	if minLen != nil {
		n, _ := strconv.Atoi(minLen[1])
		summary += fmt.Sprintf("最小长度 %d 位；", n)
		if n < 8 {
			issues = append(issues, "最小长度不足 8 位")
		}
	}
	if maxAge != nil {
		n, _ := strconv.Atoi(maxAge[1])
		summary += fmt.Sprintf("最长有效期 %d 天；", n)
		if n <= 0 || n > 90 {
			issues = append(issues, "最长有效期未设置或超过 90 天")
		}
	} else if maxAgeNever {
		summary += "最长有效期未设置；"
		issues = append(issues, "最长有效期未设置")
	}
	if hist != nil {
		summary += "口令历史 " + hist[1] + " 次"
	}
	if len(issues) > 0 {
		return "warn", summary + "；存在不足：" + strings.Join(issues, "、")
	}
	return "pass", summary
}

var reWinFW = regexp.MustCompile(`(?i)\b(Domain|Private|Public)\s+(True|False)\b`)

func evalWinFirewall(output string) (string, string) {
	matches := reWinFW.FindAllStringSubmatch(output, -1)
	if len(matches) == 0 {
		return "warn", "未能解析 Windows 防火墙配置状态，建议人工核查"
	}
	enabled, disabled := 0, 0
	var off []string
	for _, m := range matches {
		if strings.EqualFold(m[2], "True") {
			enabled++
		} else {
			disabled++
			off = append(off, m[1])
		}
	}
	if disabled == 0 {
		return "pass", fmt.Sprintf("Windows 防火墙已启用（%d 个配置文件均为 True）", enabled)
	}
	if enabled > 0 {
		return "warn", "Windows 防火墙仅部分启用，未启用配置文件：" + strings.Join(off, "、")
	}
	return "fail", "Windows 防火墙未启用（Domain/Private/Public 均为 False）"
}

func evalWinHotfix(output string) (string, string) {
	lines := nonEmptyLines(output)
	if len(lines) == 0 {
		return "warn", "未能获取 Windows 补丁信息（PowerShell 不可用或权限不足）"
	}
	show := lines
	if len(show) > 5 {
		show = show[:5]
	}
	return "info", "最近安装补丁（Top 5）：" + strings.Join(show, "；")
}

func evalWinLocalAdmins(output string) (string, string) {
	lines := nonEmptyLines(output)
	if len(lines) == 0 {
		return "warn", "未能获取 Administrators 组成员（PowerShell 不可用或权限不足）"
	}
	return "info", fmt.Sprintf("Administrators 组成员共 %d 个，请确认遵循最小权限原则：%s", len(lines), strings.Join(lines, "、"))
}
