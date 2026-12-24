package asset

import (
	"strings"
	"testing"
)

func TestEvaluatorsLinuxExtra(t *testing.T) {
	if s, _ := evalLoginLockout("---PAM---\nauth required pam_faillock.so preauth silent deny=5 unlock_time=900\n---FAILLOCK---\ndeny = 5\nunlock_time = 900\n"); s != "pass" {
		t.Errorf("login lockout pass = %q", s)
	}
	if s, _ := evalLoginLockout("---PAM---\n---FAILLOCK---\n"); s != "warn" {
		t.Errorf("login lockout none = %q", s)
	}
	if s, _ := evalSessionTimeout("---TMOUT---\nexport TMOUT=600\n---SSH---\nclientaliveinterval 300\nclientalivecountmax 3\n---UMASK---\numask 027\n"); s != "pass" {
		t.Errorf("session timeout = %q", s)
	}
	if s, _ := evalSessionTimeout("---TMOUT---\n---SSH---\n---UMASK---\n"); s != "warn" {
		t.Errorf("session timeout none = %q", s)
	}
	if s, _ := evalMandatoryAccess("---SELINUX---\nEnforcing\n---APPARMOR---\n---POLICY---\nSELINUX=enforcing\n"); s != "pass" {
		t.Errorf("mandatory access = %q", s)
	}
	if s, _ := evalMalwareProtection("---PROC---\nclamd\n---SVC---\n---PKG---\nclamav\n"); s != "pass" {
		t.Errorf("malware protection = %q", s)
	}
	if s, _ := evalFileIntegrity("---TOOLS---\naide-installed\n---SUID---\n/usr/bin/sudo\n---WW---\n"); s != "pass" {
		t.Errorf("file integrity pass = %q", s)
	}
	if s, _ := evalFileIntegrity("---TOOLS---\naide-installed\n---SUID---\n---WW---\n/etc/test\n"); s != "fail" {
		t.Errorf("file integrity ww = %q", s)
	}
	if s, _ := evalCronSecurity("---PERMS---\n644 root:root /etc/crontab\n755 root:root /etc/cron.d\n---JOBS---\n---SVC---\nactive\n"); s != "pass" {
		t.Errorf("cron = %q", s)
	}
	if s, _ := evalKernelHardening("V1=0\nV2=0\nV3=0\nV4=0\nV5=0\nV6=1\nV7=2\nV8=1\nV9=1\nV10=0\n"); s != "pass" {
		t.Errorf("kernel hardening = %q", s)
	}
	if s, _ := evalKernelHardening("V1=1\nV6=0\nV7=0\n"); s != "warn" {
		t.Errorf("kernel hardening weak = %q", s)
	}
	if s, _ := evalLogRetention("---JOURNALD---\n---RSYSLOG---\n*.* @@10.0.0.1:514\n---LOGROTATE---\n"); s != "pass" {
		t.Errorf("log retention = %q", s)
	}
	if s, _ := evalBackupRecovery("---TOOLS---\nrsync\n---JOBS---\nbackup.sh\n---TIMERS---\n---CONF---\n"); s != "pass" {
		t.Errorf("backup recovery = %q", s)
	}
	if s, _ := evalResidualInfo("---SWAP---\n---CORE---\n|/usr/share/apport\n---SYSCTL---\n0 1\n---CRYPT---\n"); s != "pass" {
		t.Errorf("residual info = %q", s)
	}
	if s, _ := evalResidualInfo("---SWAP---\nNAME TYPE\n/swapfile file\n---CORE---\ncore\n---SYSCTL---\n1 1\n---CRYPT---\n"); s != "warn" {
		t.Errorf("residual info risky = %q", s)
	}
	if s, _ := evalTrustedBoot("UEFI=no\nno-tpm-device\n"); s != "warn" {
		t.Errorf("trusted boot none = %q", s)
	}
	redisBad := "---SERVICES---\nredis-server\n---PROCS---\nredis-server\n---MYSQL---\n---POSTGRES---\n---PGHBA---\n---REDIS---\n# /etc/redis/redis.conf\nbind 0.0.0.0\nprotected-mode yes\n---MONGO---\n"
	if s, _ := evalDatabaseSecurity(redisBad); s != "fail" {
		t.Errorf("redis no requirepass = %q", s)
	}
	if s, _ := evalDatabaseSecurity("---SERVICES---\n---PROCS---\n---MYSQL---\n---POSTGRES---\n---PGHBA---\n---REDIS---\n---MONGO---\n"); s != "info" {
		t.Errorf("no database = %q", s)
	}
	nginxOK := "---PROCS---\nnginx\n---NGINX---\n# /etc/nginx/nginx.conf\nserver_tokens off;\nautoindex off;\naccess_log /var/log/nginx/access.log;\nerror_log /var/log/nginx/error.log;\nssl_protocols TLSv1.2 TLSv1.3;\n---APACHE---\n---TOMCAT---\n"
	if s, _ := evalWebMiddleware(nginxOK); s != "pass" {
		t.Errorf("nginx ok = %q", s)
	}
	if s, _ := evalWebMiddleware("---PROCS---\nnginx\n---NGINX---\n# /etc/nginx/nginx.conf\nserver_tokens on;\n---APACHE---\n---TOMCAT---\n"); s != "warn" {
		t.Errorf("nginx weak = %q", s)
	}
	if s, _ := evalContainerSecurity("---DOCKER---\ndocker-not-found\n---SOCKET---\nno-docker-sock\n---TCP---\n---PROC---\n"); s != "info" {
		t.Errorf("docker absent = %q", s)
	}
	if s, _ := evalContainerSecurity("---DOCKER---\n24.0\nactive\n---SOCKET---\n660 root:docker /var/run/docker.sock\n---TCP---\n-H tcp://0.0.0.0:2375\n---PROC---\nroot dockerd\n"); s != "fail" {
		t.Errorf("docker tcp exposed = %q", s)
	}
}

func TestEvaluatorsWindowsExtra(t *testing.T) {
	if s, _ := evalWinAccountLockout("Lockout threshold: 5\nLockout duration (minutes): 30\nLockout observation window (minutes): 30\n"); s != "pass" {
		t.Errorf("lockout pass = %q", s)
	}
	if s, _ := evalWinAccountLockout("Lockout threshold: Never\nLockout duration (minutes): 30\n"); s != "warn" {
		t.Errorf("lockout never = %q", s)
	}
	if s, _ := evalWinAccountsGuest("USER|Administrator|True|True|S-1-5-21-1-500\nUSER|Guest|False|True|S-1-5-21-1-501\n"); s != "pass" {
		t.Errorf("accounts pass = %q", s)
	}
	if s, _ := evalWinAccountsGuest("USER|Auditor|True|False|S-1-5-21-1-1001\n"); s != "fail" {
		t.Errorf("accounts blank pwd = %q", s)
	}
	if s, _ := evalWinUAC("EnableLUA : 1\nConsentPromptBehaviorAdmin : 2\nPromptOnSecureDesktop : 1\n"); s != "pass" {
		t.Errorf("uac pass = %q", s)
	}
	if s, _ := evalWinRemoteDesktop("fDenyTSConnections=0\nUserAuthentication=1\nMinEncryptionLevel=3\nSecurityLayer=2\nPortNumber=3389\n"); s != "pass" {
		t.Errorf("rdp pass = %q", s)
	}
	if s, _ := evalWinRemoteDesktop("fDenyTSConnections=0\nUserAuthentication=0\nMinEncryptionLevel=1\nSecurityLayer=0\n"); s != "warn" {
		t.Errorf("rdp weak = %q", s)
	}
	if s, _ := evalWinSMBConfig("EnableSMB1Protocol=True\nRequireSecuritySignature=False\nEnableInsecureGuestLogons=True\n"); s != "warn" {
		t.Errorf("smb weak = %q", s)
	}
	if s, _ := evalWinAuditPolicy("\"Logon\",\"Logon\",\"Success and Failure\"\n\"Object Access\",\"File System\",\"No Auditing\"\n"); s != "pass" {
		t.Errorf("audit pass = %q", s)
	}
	if s, _ := evalWinEventLog("LOG|Security|True|104857600|Circular\nLOG|System|True|33554432|Circular\n"); s != "pass" {
		t.Errorf("event log = %q", s)
	}
	if s, _ := evalWinDefender("DEFENDER|AntivirusEnabled=True|RealTimeProtectionEnabled=True|SignatureAge=1\n"); s != "pass" {
		t.Errorf("defender = %q", s)
	}
	if s, _ := evalWinRiskyServices("SVC|TlntSvr|Running|Auto\n"); s != "warn" {
		t.Errorf("risky services = %q", s)
	}
	if s, _ := evalWinShares("SHARE|IPC$|\\\\?\\pipe\\ipc|Remote IPC\nACCESS|IPC$|Everyone|Read|Allow\n"); s != "warn" {
		t.Errorf("shares weak = %q", s)
	}
	if s, _ := evalWinSecureBoot("SecureBoot=True\nTpmPresent=True|TpmReady=True\n"); s != "pass" {
		t.Errorf("secure boot = %q", s)
	}
	if s, _ := evalWinSecureBoot("SecureBoot=Unavailable\nTpmPresent=True|TpmReady=True\n"); s != "info" {
		t.Errorf("secure boot tpm fallback = %q", s)
	}
	if s, _ := evalWinBitLocker("VOL|C:|On|100\n"); s != "pass" {
		t.Errorf("bitlocker = %q", s)
	}
	if s, _ := evalWinBackupShadow("FEATURE|Windows-Server-Backup|Installed\n"); s != "pass" {
		t.Errorf("backup = %q", s)
	}
	if s, _ := evalWinResidualInfo("NoLMHash=1\nClearPageFileAtShutdown=1\nCrashDumpEnabled=0\n"); s != "pass" {
		t.Errorf("residual = %q", s)
	}
	if s, _ := evalWinDatabaseServices("DBSVC|MSSQLSERVER|Running|Auto\nSQLREG|LoginMode=2|AuditLevel=3\n"); s != "warn" {
		t.Errorf("db sql mixed = %q", s)
	}
	if s, _ := evalWinWebMiddleware("WEBSVC|W3SVC|Running|Auto\nIISFEATURE|Enabled\n"); !strings.Contains(s, "warn") {
		t.Errorf("web middleware = %q", s)
	}
}
