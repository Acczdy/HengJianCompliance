package asset

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/text/encoding/simplifiedchinese"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/util"
)

const (
	connectTimeout  = 8 * time.Second
	maxOutputBytes  = 16 * 1024
	testCommand     = "echo zhijian-asset-ok"
	testCmdTimeout  = 8 * time.Second
	truncationLabel = "\n...[输出已截断]"
)

// dialAsset opens an SSH connection using the asset's configured credentials.
// Errors never contain passwords, private keys or passphrases. The context
// cancellation aborts TCP dialing and the SSH handshake.
func dialAsset(ctx context.Context, a model.Asset) (*ssh.Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host := strings.TrimSpace(a.Host)
	if host == "" {
		return nil, fmt.Errorf("资产未配置主机地址")
	}
	port := a.Port
	if port <= 0 {
		port = 22
	}
	if port > 65535 {
		return nil, fmt.Errorf("资产端口无效：%d", port)
	}
	user := strings.TrimSpace(a.Username)
	if user == "" {
		return nil, fmt.Errorf("资产未配置登录用户名")
	}
	var auths []ssh.AuthMethod
	if strings.TrimSpace(a.PrivateKey) != "" {
		keyBytes := []byte(a.PrivateKey)
		var (
			signer ssh.Signer
			err    error
		)
		if a.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(a.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}
		if err != nil {
			return nil, fmt.Errorf("SSH 私钥解析失败，请检查私钥格式与口令")
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if a.Password != "" {
		auths = append(auths, ssh.Password(a.Password))
	}
	if len(auths) == 0 {
		return nil, fmt.Errorf("资产未配置认证凭据（请设置登录密码或私钥）")
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         connectTimeout,
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: connectTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("无法连接 %s：%s", addr, safeErr(err))
	}
	deadline := time.Now().Add(connectTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	handshakeDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-handshakeDone:
		}
	}()
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	close(handshakeDone)
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("SSH 认证或握手失败（%s）：%s", addr, safeErr(err))
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(sshConn, chans, reqs), nil
}

// runSSHCommand executes one allowlisted command with a timeout and returns
// its combined output truncated to maxOutputBytes. A timeout or context
// cancellation terminates the remote session.
func runSSHCommand(ctx context.Context, client *ssh.Client, command string, timeout time.Duration) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = defaultCheckTimeout
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	sess, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("创建 SSH 会话失败：%s", safeErr(err))
	}
	defer sess.Close()
	type result struct {
		out []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		out, runErr := sess.CombinedOutput(command)
		ch <- result{out: out, err: runErr}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		_ = sess.Close()
		return "", ctx.Err()
	case <-timer.C:
		_ = sess.Close()
		return "", fmt.Errorf("命令执行超时（超过 %s）", timeout)
	case r := <-ch:
		out := truncateOutput(decodeOutput(r.out), maxOutputBytes)
		if r.err != nil {
			// A non-zero exit status only means the remote command's last
			// statement failed (e.g. grep found nothing); the output is still
			// evaluated by the check. Timeouts and transport failures remain
			// fatal errors.
			var exitErr *ssh.ExitError
			if errors.As(r.err, &exitErr) {
				return out, nil
			}
			return out, fmt.Errorf("命令执行失败：%s", safeErr(r.err))
		}
		return out, nil
	}
}

func decodeOutput(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(b); err == nil && utf8.Valid(decoded) {
		return string(decoded)
	}
	return strings.ToValidUTF8(string(b), "")
}

func truncateOutput(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := s[:max]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + truncationLabel
}

// safeErr sanitizes and bounds an error string so it is safe to persist or
// return to callers/LLMs.
func safeErr(err error) string {
	if err == nil {
		return ""
	}
	s := sensitive.MaskText(err.Error())
	s = strings.Join(strings.Fields(s), " ")
	return util.TruncateRunes(s, 300)
}

func sanitizeErrorString(s string) string {
	return util.TruncateRunes(strings.Join(strings.Fields(sensitive.MaskText(s)), " "), 300)
}

// TestConnection opens an SSH connection, runs a harmless command and reports
// the round-trip latency. Credentials are never included in the result.
func (s *Service) TestConnection(asset model.Asset) (message string, latency time.Duration, err error) {
	if IsDatabaseAsset(asset) {
		return s.testDatabaseConnection(asset)
	}
	if normalizeOS(asset.OS) == "windows" {
		return testWindowsPort(asset)
	}
	start := time.Now()
	ctx := context.Background()
	client, derr := dialAsset(ctx, asset)
	if derr != nil {
		return "", time.Since(start), fmt.Errorf("%s", safeErr(derr))
	}
	defer client.Close()
	out, runErr := runSSHCommand(ctx, client, testCommand, testCmdTimeout)
	latency = time.Since(start)
	if runErr != nil {
		return "", latency, fmt.Errorf("SSH 命令执行失败：%s", safeErr(runErr))
	}
	if !strings.Contains(out, "zhijian-asset-ok") {
		return "", latency, fmt.Errorf("SSH 命令返回异常，未收到预期响应")
	}
	port := asset.Port
	if port <= 0 {
		port = 22
	}
	return fmt.Sprintf("SSH 连接成功（%s:%d）", strings.TrimSpace(asset.Host), port), latency, nil
}

func testWindowsPort(asset model.Asset) (message string, latency time.Duration, err error) {
	start := time.Now()
	host := strings.TrimSpace(asset.Host)
	if host == "" {
		return "", 0, fmt.Errorf("资产未配置主机地址")
	}
	port := asset.Port
	if port <= 0 {
		port = 3389
	}
	if port > 65535 {
		return "", 0, fmt.Errorf("资产端口无效：%d", port)
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, derr := net.DialTimeout("tcp", addr, connectTimeout)
	latency = time.Since(start)
	if derr != nil {
		return "", latency, fmt.Errorf("无法连接 %s：%s", addr, safeErr(derr))
	}
	_ = conn.Close()
	return fmt.Sprintf("Windows RDP 端口连接成功（%s:%d）", host, port), latency, nil
}
