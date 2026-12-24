package asset

import (
	"fmt"
	"strings"
	"time"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/util"
)

// WindowsCollectorResult is the JSON file produced by the offline Windows
// collector script and uploaded back through the web UI.
type WindowsCollectorResult struct {
	Format       string            `json:"format"`
	Version      int               `json:"version"`
	CollectedAt  string            `json:"collected_at"`
	ComputerName string            `json:"computer_name"`
	Checks       map[string]string `json:"checks"`
}

const windowsCollectorFormat = "hengjian-windows-collector"

// RunWindowsCollector evaluates locally collected Windows check output with
// the same read-only check catalog and evaluators as SSH assessments.
func (s *Service) RunWindowsCollector(asset model.Asset, payload WindowsCollectorResult, trigger string) (*model.AssetCheckRun, error) {
	if normalizeOS(asset.OS) != "windows" {
		return nil, fmt.Errorf("仅 Windows 资产支持本地采集导入")
	}
	if strings.TrimSpace(payload.Format) != windowsCollectorFormat {
		return nil, fmt.Errorf("不是有效的 Windows 采集结果文件（format 不匹配）")
	}
	if len(payload.Checks) == 0 {
		return nil, fmt.Errorf("采集结果不包含检查项数据")
	}
	specs := specsForOS("windows")
	policy := s.resolvePolicy(asset.ProjectID, nil)
	mask := policy.Enabled
	var stats sensitive.Stats
	defer func() {
		if s.audit != nil && stats.Total() > 0 {
			s.audit.RecordSanitize("remote_check", asset.ProjectID, "", stats)
		}
	}()
	maskText := func(text string) string {
		var out string
		var st sensitive.Stats
		if s.gw != nil {
			out, st = s.gw.MaskText(text, &asset, policy)
		} else {
			out, st = sensitive.MaskTextWithPolicy(text, policy)
		}
		stats = addStats(stats, st)
		return out
	}
	trigger = strings.TrimSpace(trigger)
	if trigger == "" {
		trigger = "local_collector"
	}
	now := time.Now()
	run := &model.AssetCheckRun{
		AssetID:    asset.ID,
		AssetName:  asset.Name,
		AssetHost:  asset.Host,
		ProjectID:  asset.ProjectID,
		Status:     "done",
		Trigger:    trigger,
		Sanitized:  mask,
		Total:      len(specs),
		Results:    []model.AssetCheckResult{},
		StartedAt:  now,
		UpdatedAt:  now,
	}
	if asset.ProjectID != "" {
		if p, err := s.store.GetProject(asset.ProjectID); err == nil {
			run.ProjectName = p.Name
		}
	}
	for _, spec := range specs {
		raw, ok := payload.Checks[spec.def.ID]
		output := strings.TrimSpace(raw)
		res := model.AssetCheckResult{
			CheckID:      spec.def.ID,
			Title:        spec.def.Title,
			Category:     spec.def.Category,
			StandardHint: spec.def.StandardHint,
			Severity:     spec.def.RiskLevel,
			Output:       output,
		}
		switch {
		case !ok || output == "":
			res.Status = "error"
			res.Summary = "采集结果缺少该检查项"
			res.Output = ""
		case strings.HasPrefix(strings.ToUpper(output), "ERROR:"):
			res.Status = "error"
			res.Summary = "本地采集执行失败：" + util.TruncateRunes(strings.TrimSpace(output[len("ERROR:"):]), 300)
			res.Output = ""
		default:
			status, summary := spec.eval(output)
			res.Status = normalizeResultStatus(status)
			res.Summary = summary
		}
		if mask {
			res.Output = maskText(res.Output)
			res.Summary = maskText(res.Summary)
		}
		switch res.Status {
		case "pass":
			run.Passed++
		case "warn":
			run.Warnings++
		case "fail":
			run.Failed++
		case "error":
			run.Errors++
		}
		run.Completed++
		run.Results = append(run.Results, res)
	}
	fin := time.Now()
	run.Conclusion = computeConclusion(run.Failed, run.Warnings, run.Errors)
	run.RiskLevel = computeRiskLevel(run.Failed, run.Warnings, run.Errors)
	run.FinishedAt = &fin
	run.UpdatedAt = fin
	if err := s.store.SaveAssetCheckRun(run); err != nil {
		return nil, fmt.Errorf("保存本地采集结果失败: %w", err)
	}
	if docID, err := s.ingestEvidenceWithPolicy(run, asset, policy); err == nil && docID != "" {
		run.EvidenceDocID = docID
		if err := s.store.SaveAssetCheckRun(run); err != nil {
			return nil, fmt.Errorf("保存本地采集结果失败: %w", err)
		}
	}
	return run, nil
}

// WindowsCollectorScript returns the read-only PowerShell collector that can be
// run locally on a Windows server (e.g. over RDP) to produce a result JSON.
func WindowsCollectorScript() string {
	return windowsCollectorScript
}

const windowsCollectorScript = `$ErrorActionPreference = 'Continue'
$checks = [ordered]@{}
try {
  $checks['win_os_info'] = (Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber | Format-List | Out-String -Width 4096)
} catch {
  $checks['win_os_info'] = 'ERROR: ' + $_.Exception.Message
}
try {
  $checks['win_password_policy'] = ((net accounts 2>&1) | Out-String -Width 4096)
} catch {
  $checks['win_password_policy'] = 'ERROR: ' + $_.Exception.Message
}
try {
  $checks['win_firewall'] = (Get-NetFirewallProfile | Select-Object Name,Enabled | Format-Table -AutoSize | Out-String -Width 4096)
} catch {
  $checks['win_firewall'] = 'ERROR: ' + $_.Exception.Message
}
try {
  $checks['win_hotfix'] = (Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 -Property HotFixID,InstalledOn | Format-Table -AutoSize | Out-String -Width 4096)
} catch {
  $checks['win_hotfix'] = 'ERROR: ' + $_.Exception.Message
}
try {
  $checks['win_local_admins'] = (Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object -ExpandProperty Name | Out-String -Width 4096)
} catch {
  $checks['win_local_admins'] = 'ERROR: ' + $_.Exception.Message
}
$result = [ordered]@{
  format        = 'hengjian-windows-collector'
  version       = 1
  collected_at  = (Get-Date).ToString('o')
  computer_name = $env:COMPUTERNAME
  checks        = $checks
}
$json = $result | ConvertTo-Json -Depth 4
$dir = [Environment]::GetFolderPath('Desktop')
if ([string]::IsNullOrWhiteSpace($dir) -or -not (Test-Path $dir)) { $dir = (Get-Location).Path }
$out = Join-Path $dir 'windows-check-result.json'
[System.IO.File]::WriteAllText($out, $json, (New-Object System.Text.UTF8Encoding($false)))
Write-Host ('Saved: ' + $out)
`
