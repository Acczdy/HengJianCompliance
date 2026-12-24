package asset

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestCatalogLinuxAndWindows(t *testing.T) {
	linux := Catalog("linux")
	if len(linux) < 24 || len(linux) > 30 {
		t.Fatalf("linux catalog size = %d, want 24-30", len(linux))
	}
	seen := map[string]bool{}
	for _, d := range linux {
		if d.ID == "" || d.Title == "" || d.Category == "" || d.Description == "" || d.StandardHint == "" || d.RiskLevel == "" || d.OS == "" {
			t.Errorf("incomplete check definition: %+v", d)
		}
		if d.OS != "linux" {
			t.Errorf("check %s os = %q", d.ID, d.OS)
		}
		if seen[d.ID] {
			t.Errorf("duplicate check id %s", d.ID)
		}
		seen[d.ID] = true
	}
	if got := Catalog(""); len(got) != len(linux) {
		t.Errorf("empty os should default to linux, got %d", len(got))
	}
	if got := Catalog("unknown-os"); len(got) != len(linux) {
		t.Errorf("unknown os should default to linux, got %d", len(got))
	}
	win := Catalog("windows")
	if len(win) < 18 {
		t.Fatalf("windows catalog size = %d, want >= 18", len(win))
	}
	for _, d := range win {
		if d.OS != "windows" || d.ID == "" || d.Title == "" || d.Category == "" || d.Description == "" || d.StandardHint == "" || d.RiskLevel == "" {
			t.Errorf("bad windows check: %+v", d)
		}
		if seen[d.ID] {
			t.Errorf("duplicate check id %s", d.ID)
		}
		seen[d.ID] = true
	}
}

func TestCatalogCommandsAreReadOnly(t *testing.T) {
	forbidden := []string{
		"rm -rf", "rm -f", "mkfs", "shutdown", "reboot", "chmod", "chown",
		"useradd", "usermod", "userdel", "iptables -A", "iptables -F",
		"iptables -P", "dd if=", "> /etc", "tee /etc", "truncate", "kill ",
		"systemctl restart", "systemctl stop", "mount ", "umount ",
	}
	for _, osName := range []string{"linux", "windows"} {
		for _, spec := range specsForOS(osName) {
			cmd := strings.ToLower(spec.command)
			if strings.TrimSpace(cmd) == "" {
				t.Errorf("%s command empty", spec.def.ID)
			}
			for _, bad := range forbidden {
				re := regexp.MustCompile(`\b` + regexp.QuoteMeta(strings.ToLower(bad)) + `\b`)
				if re.MatchString(cmd) {
					t.Errorf("%s command contains forbidden %q: %s", spec.def.ID, bad, spec.command)
				}
			}
		}
	}
}

func TestResolveChecks(t *testing.T) {
	all := resolveChecks("linux", nil)
	if len(all) < 10 {
		t.Fatalf("resolveChecks all = %d", len(all))
	}
	selected := resolveChecks("linux", []string{"linux_ssh_config", "linux_accounts", "does_not_exist"})
	if len(selected) != 2 {
		t.Fatalf("selected = %d, want 2", len(selected))
	}
	if selected[0].def.ID != "linux_accounts" || selected[1].def.ID != "linux_ssh_config" {
		t.Fatalf("selected order/ids: %s, %s", selected[0].def.ID, selected[1].def.ID)
	}
	if got := resolveChecks("linux", []string{"win_firewall"}); len(got) != 0 {
		t.Fatalf("windows check resolved for linux: %d", len(got))
	}
}

func TestEvaluatorsLinux(t *testing.T) {
	cases := []struct {
		name   string
		eval   func(string) (string, string)
		input  string
		status string
	}{
		{
			name:   "host info",
			eval:   evalHostInfo,
			input:  "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\nVERSION_ID=\"22.04\"\n---\nLinux 6.5.0-44-generic x86_64\nweb-01\nup 3 days\n",
			status: "info",
		},
		{
			name:   "host info empty",
			eval:   evalHostInfo,
			input:  "",
			status: "warn",
		},
		{
			name: "password policy strong",
			eval: evalPasswordPolicy,
			input: "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nPASS_MIN_LEN 8\nENCRYPT_METHOD SHA512\n---PAM---\n" +
				"password requisite pam_pwquality.so retry=3 minlen=10 dcredit=-1 ucredit=-1\n" +
				"password requisite pam_pwhistory.so remember=5\n---PWQUALITY---\nminlen = 10\n",
			status: "pass",
		},
		{
			name:   "password policy weak",
			eval:   evalPasswordPolicy,
			input:  "PASS_MAX_DAYS 999\nPASS_MIN_LEN 6\n---PAM---\n---PWQUALITY---\n",
			status: "warn",
		},
		{
			name:   "password policy missing",
			eval:   evalPasswordPolicy,
			input:  "---PAM---\n---PWQUALITY---\n",
			status: "fail",
		},
		{
			name:   "accounts clean",
			eval:   evalAccounts,
			input:  "UID0:root:/bin/bash\n---EMPTYPASS---\n---SHADOW---\n",
			status: "pass",
		},
		{
			name:   "accounts extra uid0",
			eval:   evalAccounts,
			input:  "UID0:root:/bin/bash\nUID0:toor:/bin/bash\n---EMPTYPASS---\n---SHADOW---\n",
			status: "fail",
		},
		{
			name:   "accounts empty shadow",
			eval:   evalAccounts,
			input:  "UID0:root:/bin/bash\n---EMPTYPASS---\n---SHADOW---\nEMPTYSHADOW:guest\n",
			status: "fail",
		},
		{
			name:   "accounts no shadow access",
			eval:   evalAccounts,
			input:  "UID0:root:/bin/bash\n---EMPTYPASS---\n---SHADOW---\nNOACCESS\n",
			status: "warn",
		},
		{
			name:   "ssh hardened",
			eval:   evalSSHConfig,
			input:  "permitrootlogin no\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 3\n---CONF---\n",
			status: "pass",
		},
		{
			name:   "ssh risks",
			eval:   evalSSHConfig,
			input:  "permitrootlogin yes\npasswordauthentication yes\npermitemptypasswords no\nmaxauthtries 6\n---CONF---\n",
			status: "warn",
		},
		{
			name:   "ssh empty password fail",
			eval:   evalSSHConfig,
			input:  "permitrootlogin no\npasswordauthentication no\npermitemptypasswords yes\n---CONF---\n",
			status: "fail",
		},
		{
			name:   "ssh unavailable",
			eval:   evalSSHConfig,
			input:  "---CONF---\n#PermitRootLogin yes\n",
			status: "warn",
		},
		{
			name:   "audit and rsyslog active",
			eval:   evalAuditLogging,
			input:  "active\nactive\n---AUDITD---\n-w /etc/passwd -p wa\n---RSYSLOG---\n*.* /var/log/all.log\n",
			status: "pass",
		},
		{
			name:   "audit only",
			eval:   evalAuditLogging,
			input:  "inactive\nactive\n---AUDITD---\n-w /etc/passwd -p wa\n---RSYSLOG---\n",
			status: "warn",
		},
		{
			name:   "audit none",
			eval:   evalAuditLogging,
			input:  "inactive\ninactive\n---AUDITD---\n---RSYSLOG---\n",
			status: "fail",
		},
		{
			name:   "firewall active",
			eval:   evalFirewall,
			input:  "firewalld=active\nufw=inactive\niptables=inactive\nnftables=inactive\n---IPT---\n",
			status: "pass",
		},
		{
			name:   "firewall rules only",
			eval:   evalFirewall,
			input:  "firewalld=inactive\n---IPT---\n-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n",
			status: "pass",
		},
		{
			name:   "firewall open",
			eval:   evalFirewall,
			input:  "firewalld=inactive\n---IPT---\n-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n",
			status: "fail",
		},
		{
			name:   "firewall unknown",
			eval:   evalFirewall,
			input:  "firewalld=inactive\n---IPT---\n",
			status: "warn",
		},
		{
			name:   "ntp synced",
			eval:   evalNTPSync,
			input:  "NTPSynchronized=yes\nNTP=yes\n---CONF---\npool 2.ubuntu.pool.ntp.org iburst\n---STATUS---\n",
			status: "pass",
		},
		{
			name:   "ntp configured not synced",
			eval:   evalNTPSync,
			input:  "NTPSynchronized=no\n---CONF---\nserver time.example.com iburst\n---STATUS---\n",
			status: "warn",
		},
		{
			name:   "ntp missing",
			eval:   evalNTPSync,
			input:  "---CONF---\n---STATUS---\n",
			status: "fail",
		},
		{
			name:   "os modern",
			eval:   evalOSPatch,
			input:  "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\nVERSION_ID=\"22.04\"\n6.5.0-44-generic\n---KERNELS---\nlinux-image-6.5.0\n---LAST---\n",
			status: "pass",
		},
		{
			name:   "os outdated",
			eval:   evalOSPatch,
			input:  "PRETTY_NAME=\"CentOS Linux 7 (Core)\"\nVERSION_ID=\"7\"\n3.10.0-1160.el7.x86_64\n---KERNELS---\n---LAST---\n",
			status: "warn",
		},
		{
			name:   "os unknown",
			eval:   evalOSPatch,
			input:  "---KERNELS---\n---LAST---\n",
			status: "info",
		},
		{
			name:   "disk encrypted",
			eval:   evalDiskEncryption,
			input:  "sda1 ext4 / /dev/sda1\n---CRYPT---\n/dev/sda2: TYPE=\"crypto_LUKS\"\n---MOUNT---\n",
			status: "pass",
		},
		{
			name:   "disk plain",
			eval:   evalDiskEncryption,
			input:  "sda1 ext4 / /dev/sda1\n---CRYPT---\n---MOUNT---\n",
			status: "warn",
		},
		{
			name:   "listening local only",
			eval:   evalListeningPorts,
			input:  "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp LISTEN 0 128 127.0.0.1:3306 0.0.0.0:* users:((\"mysqld\",pid=1,fd=3))\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=2,fd=4))\n",
			status: "pass",
		},
		{
			name:   "listening risky exposed",
			eval:   evalListeningPorts,
			input:  "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:((\"redis\",pid=1,fd=3))\n",
			status: "warn",
		},
		{
			name:   "listening unavailable",
			eval:   evalListeningPorts,
			input:  "",
			status: "warn",
		},
		{
			name: "key perms ok",
			eval: evalKeyFilePerms,
			input: "644 root:root /etc/passwd\n644 root:root /etc/group\n640 root:shadow /etc/shadow\n640 root:shadow /etc/gshadow\n" +
				"644 root:root /etc/ssh/sshd_config\n---KEYS---\n600 root:root /etc/ssh/ssh_host_rsa_key\n600 root:root /root/.ssh/authorized_keys\n",
			status: "pass",
		},
		{
			name:   "key perms world readable shadow",
			eval:   evalKeyFilePerms,
			input:  "644 root:root /etc/passwd\n644 root:root /etc/shadow\n---KEYS---\n",
			status: "fail",
		},
		{
			name:   "key perms host key readable",
			eval:   evalKeyFilePerms,
			input:  "640 root:shadow /etc/shadow\n---KEYS---\n644 root:root /etc/ssh/ssh_host_rsa_key\n",
			status: "fail",
		},
		{
			name:   "key perms unavailable",
			eval:   evalKeyFilePerms,
			input:  "---KEYS---\n",
			status: "warn",
		},
		{
			name:   "sudo clean",
			eval:   evalSudoNopasswd,
			input:  "",
			status: "pass",
		},
		{
			name:   "sudo restricted",
			eval:   evalSudoNopasswd,
			input:  "deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart app\n",
			status: "warn",
		},
		{
			name:   "sudo all",
			eval:   evalSudoNopasswd,
			input:  "dev ALL=(ALL) NOPASSWD: ALL\n",
			status: "fail",
		},
		{
			name:   "sudo no access",
			eval:   evalSudoNopasswd,
			input:  "NOACCESS\n",
			status: "warn",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, summary := tc.eval(tc.input)
			if status != tc.status {
				t.Fatalf("status = %q, want %q (summary=%q)", status, tc.status, summary)
			}
			if strings.TrimSpace(summary) == "" {
				t.Fatalf("empty summary")
			}
		})
	}
}

func TestEvaluatorsWindows(t *testing.T) {
	if status, _ := evalWinOSInfo("Caption : Microsoft Windows Server 2022\nVersion : 10.0.20348\n"); status != "info" {
		t.Errorf("win os info = %q", status)
	}
	if status, _ := evalWinPasswordPolicy("Minimum password length:                  8\nMaximum password age (days):             90\n"); status != "pass" {
		t.Errorf("win password strong = %q", status)
	}
	if status, _ := evalWinPasswordPolicy("Minimum password length:                  4\nMaximum password age (days):             999\n"); status != "warn" {
		t.Errorf("win password weak = %q", status)
	}
	if status, _ := evalWinFirewall("Name   Enabled\n----   -------\nDomain True\nPrivate True\nPublic True\n"); status != "pass" {
		t.Errorf("win firewall all on = %q", status)
	}
	if status, _ := evalWinFirewall("Name   Enabled\n----   -------\nDomain True\nPrivate False\nPublic False\n"); status != "warn" {
		t.Errorf("win firewall partial = %q", status)
	}
	if status, _ := evalWinFirewall("Name   Enabled\n----   -------\nDomain False\nPrivate False\nPublic False\n"); status != "fail" {
		t.Errorf("win firewall off = %q", status)
	}
	if status, _ := evalWinHotfix("KB5034441  1/10/2025 12:00:00 AM\n"); status != "info" {
		t.Errorf("win hotfix = %q", status)
	}
	if status, _ := evalWinLocalAdmins("HOST\\Administrator\nHOST\\ops\n"); status != "info" {
		t.Errorf("win local admins = %q", status)
	}
}

func TestWindowsCommandsUseEncodedPowerShell(t *testing.T) {
	const prefix = "powershell -NoProfile -NonInteractive -EncodedCommand "
	for _, spec := range specsForOS("windows") {
		if !strings.HasPrefix(spec.command, prefix) {
			t.Errorf("%s command not encoded: %s", spec.def.ID, spec.command)
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(spec.command, prefix))
		if err != nil || len(raw) < 2 || len(raw)%2 != 0 {
			t.Errorf("%s invalid encoded command: %v", spec.def.ID, err)
			continue
		}
		u := make([]uint16, len(raw)/2)
		for i := range u {
			u[i] = uint16(raw[i*2]) | uint16(raw[i*2+1])<<8
		}
		script := string(utf16.Decode(u))
		if strings.TrimSpace(script) == "" {
			t.Errorf("%s empty script", spec.def.ID)
		}
	}
}

func TestEvaluatorsWindowsLocalized(t *testing.T) {
	zh := "强制用户在时间到期之后多久必须注销?: 从不\r\n密码最短使用期限: 0 天\r\n密码最长使用期限: 42 天\r\n密码长度最小值: 12 个字符\r\n密码历史记录: 5\r\n"
	if status, summary := evalWinPasswordPolicy(zh); status != "pass" {
		t.Errorf("zh password policy = %q (%s)", status, summary)
	}
	if status, _ := evalWinPasswordPolicy("密码长度最小值: 8\r\n密码最长使用期限: 从不\r\n"); status != "warn" {
		t.Errorf("zh password policy never expires = %q", status)
	}
	if status, summary := evalWinPasswordPolicy("Maximum password age (days): 90\nMinimum password length: 8\n"); status != "pass" {
		t.Errorf("en password policy with (days) = %q (%s)", status, summary)
	}
}

func TestDecodeOutputGBK(t *testing.T) {
	want := "密码最长使用期限: 42 天"
	gbk, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(want))
	if err != nil {
		t.Fatal(err)
	}
	if got := decodeOutput(gbk); got != want {
		t.Fatalf("decodeOutput(GBK) = %q, want %q", got, want)
	}
	if got := decodeOutput([]byte("plain ascii")); got != "plain ascii" {
		t.Fatalf("decodeOutput(ASCII) = %q", got)
	}
}

func TestWindowsCollectorScriptCoversCatalog(t *testing.T) {
	script := WindowsCollectorScript()
	for _, spec := range windowsCheckSpecs() {
		key := "$checks['" + spec.def.ID + "']"
		if !strings.Contains(script, key) {
			t.Errorf("collector script missing %s", spec.def.ID)
		}
	}
	if !strings.Contains(script, "hengjian-windows-collector") {
		t.Errorf("collector script missing format marker")
	}
}
