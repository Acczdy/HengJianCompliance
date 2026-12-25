package asset

import (
	"context"
	"fmt"
	"strings"

	"data-security-assessor/internal/model"
)

type HostCheckOutcome struct {
	CheckID      string `json:"check_id"`
	Title        string `json:"title"`
	Category     string `json:"category"`
	StandardHint string `json:"standard_hint,omitempty"`
	RiskLevel    string `json:"risk_level"`
	Status       string `json:"status"`
	Summary      string `json:"summary"`
	Output       string `json:"output,omitempty"`
}

type HostInspection struct {
	AssetID   string             `json:"asset_id"`
	AssetName string             `json:"asset_name"`
	OS        string             `json:"os"`
	Checks    []HostCheckOutcome `json:"checks"`
}

var hostCheckGroups = map[string][]string{
	"system":     {"linux_host_info", "linux_os_patch"},
	"identity":   {"linux_password_policy", "linux_accounts", "linux_login_lockout", "linux_session_timeout"},
	"access":     {"linux_ssh_config", "linux_key_file_perms", "linux_sudo_nopasswd", "linux_mandatory_access", "linux_cron_security"},
	"network":    {"linux_firewall", "linux_listening_ports", "linux_ssh_config", "linux_kernel_hardening"},
	"audit":      {"linux_audit_logging", "linux_ntp_sync", "linux_log_retention"},
	"intrusion":  {"linux_os_patch", "linux_listening_ports", "linux_kernel_hardening", "linux_file_integrity", "linux_container_security"},
	"malware":    {"linux_malware_protection"},
	"trusted":    {"linux_trusted_boot", "linux_file_integrity"},
	"data":       {"linux_disk_encryption", "linux_residual_info"},
	"backup":     {"linux_backup_recovery"},
	"database":   {"linux_database_security"},
	"middleware": {"linux_web_middleware"},
}

// HostCheckIDsForGroup returns Linux check IDs for a named group or all.
func HostCheckIDsForGroup(group string) []string {
	g := strings.ToLower(strings.TrimSpace(group))
	if g == "" || g == "all" {
		out := make([]string, 0, len(linuxCheckSpecs()))
		for _, spec := range linuxCheckSpecs() {
			out = append(out, spec.def.ID)
		}
		return out
	}
	ids, ok := hostCheckGroups[g]
	if !ok {
		return nil
	}
	return append([]string{}, ids...)
}

// HostCheckGroups returns a copy of named check groups.
func HostCheckGroups() map[string][]string {
	out := map[string][]string{"all": HostCheckIDsForGroup("all")}
	for k, v := range hostCheckGroups {
		out[k] = append([]string{}, v...)
	}
	return out
}

// InspectHost runs selected Linux read-only SSH checks without persisting runs.
func (s *Service) InspectHost(ctx context.Context, asset model.Asset, checkIDs []string) (*HostInspection, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if IsDatabaseAsset(asset) {
		return nil, fmt.Errorf("资产 %s 是数据库类型，请使用数据库检查工具", asset.Name)
	}
	if normalizeOS(asset.OS) != "linux" {
		return nil, fmt.Errorf("主机 MCP 检查当前支持 Linux SSH 资产；Windows 主机请使用本地采集脚本")
	}
	specs := resolveChecks("linux", checkIDs)
	if len(specs) == 0 {
		return nil, fmt.Errorf("没有匹配的 Linux 主机检查项")
	}
	client, err := dialAsset(ctx, asset)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	policy := s.resolvePolicy(asset.ProjectID, nil)
	mask := func(text string) string {
		if text == "" {
			return ""
		}
		if s.gw != nil && policy.Enabled {
			out, _ := s.gw.MaskText(text, &asset, policy)
			return out
		}
		return text
	}
	out := &HostInspection{AssetID: asset.ID, AssetName: asset.Name, OS: "linux"}
	for _, spec := range specs {
		res := HostCheckOutcome{
			CheckID:      spec.def.ID,
			Title:        spec.def.Title,
			Category:     spec.def.Category,
			StandardHint: spec.def.StandardHint,
			RiskLevel:    spec.def.RiskLevel,
		}
		cmdOut, cmdErr := runSSHCommand(ctx, client, spec.command, spec.timeout)
		if cmdErr != nil {
			res.Status = "error"
			res.Summary = mask("检查命令执行失败：" + sanitizeErrorString(cmdErr.Error()))
		} else {
			status, summary := spec.eval(cmdOut)
			res.Status = normalizeResultStatus(status)
			res.Summary = mask(summary)
			res.Output = mask(strings.TrimSpace(cmdOut))
			if len(res.Output) > 4000 {
				res.Output = res.Output[:4000] + "\n...[输出已截断]"
			}
		}
		out.Checks = append(out.Checks, res)
	}
	return out, nil
}
