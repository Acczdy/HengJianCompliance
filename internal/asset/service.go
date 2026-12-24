package asset

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"data-security-assessor/internal/audit"
	"data-security-assessor/internal/gateway"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/store"
	"data-security-assessor/internal/util"
)

const (
	statusUnassessed = "未测评"
	statusAssessing  = "测评中"
	statusPass       = "符合"
	statusPartial    = "部分符合"
	statusFail       = "不符合"
	statusAbnormal   = "测评异常"
)

type projectJob struct {
	progress model.AssessmentProgress
	assetIDs map[string]bool
	checkIDs []string
}

type jobSnapshot struct {
	progress model.AssessmentProgress
	assetIDs map[string]bool
	checkIDs []string
}

// liveRun tracks a synchronous run (usually triggered from an AI chat tool) so
// that ActiveStatus/ListLedger/BuildGraph observe in-flight progress.
type liveRun struct {
	runID             string
	projectID         string
	assetID           string
	assetName         string
	total             int
	completed         int
	currentCheckID    string
	currentCheckTitle string
	startedAt         time.Time
	updatedAt         time.Time
}

func cloneLiveRun(l *liveRun) *liveRun {
	if l == nil {
		return nil
	}
	c := *l
	return &c
}

// Service provides asset ledger, SSH remote assessment and graph APIs.
type Service struct {
	store *store.Store
	retr  *retrieval.Service
	gw    *gateway.Gateway
	audit *audit.Service

	mu   sync.Mutex
	jobs map[string]*projectJob
	live map[string]*liveRun // keyed by run ID

	docMu sync.Mutex
}

func New(st *store.Store, retr *retrieval.Service) *Service {
	return &Service{
		store: st,
		retr:  retr,
		gw:    gateway.New(st),
		audit: audit.New(st),
		jobs:  map[string]*projectJob{},
		live:  map[string]*liveRun{},
	}
}

// resolvePolicy returns the effective sensitive policy for a project, applying
// an optional per-request override.
func (s *Service) resolvePolicy(projectID string, override *bool) sensitive.Policy {
	cfg, err := s.store.GetConfig()
	if err != nil {
		cfg = model.AppConfig{}
	}
	p := gateway.ResolvePolicy(s.store, cfg, projectID)
	if override != nil {
		p.Enabled = *override
	}
	return p
}

func (s *Service) effectiveMask(override *bool) bool {
	return s.resolvePolicy("", override).Enabled
}

func computeConclusion(failed, warnings, errors int) string {
	if failed > 0 {
		return statusFail
	}
	if warnings > 0 || errors > 0 {
		return statusPartial
	}
	return statusPass
}

func computeRiskLevel(failed, warnings, errors int) string {
	if failed > 0 {
		return "high"
	}
	if warnings > 0 || errors > 0 {
		return "medium"
	}
	return "low"
}

func progressPercent(completed, total int) int {
	if total <= 0 {
		return 0
	}
	p := completed * 100 / total
	if p < 0 {
		return 0
	}
	if p > 100 {
		return 100
	}
	return p
}

func cloneProgress(p model.AssessmentProgress) model.AssessmentProgress {
	if p.StartedAt != nil {
		t := *p.StartedAt
		p.StartedAt = &t
	}
	if p.FinishedAt != nil {
		t := *p.FinishedAt
		p.FinishedAt = &t
	}
	return p
}

// ListLedger returns the asset ledger for a project (or all projects when
// projectID is empty), combining each asset with its latest run state and any
// active background job state. Credentials are always masked.
func (s *Service) ListLedger(projectID string) ([]model.AssetLedgerItem, error) {
	assets, err := s.store.ListAssets()
	if err != nil {
		return nil, err
	}
	runs, err := s.store.ListAssetRuns()
	if err != nil {
		return nil, err
	}
	latest := map[string]*model.AssetCheckRun{}
	for i := range runs {
		r := runs[i]
		if _, ok := latest[r.AssetID]; !ok {
			rr := r
			latest[r.AssetID] = &rr
		}
	}
	snaps := s.snapshots()
	liveByAsset := s.liveSnapshotsByAsset()
	out := make([]model.AssetLedgerItem, 0, len(assets))
	for _, a := range assets {
		if projectID != "" && a.ProjectID != projectID {
			continue
		}
		item := model.AssetLedgerItem{Asset: model.MaskAsset(a)}
		run := latest[a.ID]
		snap, hasJob := snaps[a.ProjectID]
		live := liveByAsset[a.ID]
		active := (hasJob && snap.progress.Running && snap.assetIDs[a.ID]) || live != nil
		if active {
			item.AssessmentStatus = statusAssessing
			item.Running = true
			if live != nil && (run == nil || run.Status != "running") {
				// A synchronous run has registered live progress; render it even
				// before the persisted run is visible.
				item.Total = live.total
				item.Completed = live.completed
				item.Progress = progressPercent(live.completed, live.total)
				item.CurrentCheck = live.currentCheckTitle
				item.LastRunID = live.runID
				t := live.updatedAt
				item.LastCheckedAt = &t
				out = append(out, item)
				continue
			}
			if run != nil && run.Status == "running" {
				item.Total = run.Total
				item.Completed = run.Completed
				item.Passed = run.Passed
				item.Warnings = run.Warnings
				item.Failed = run.Failed
				item.Errors = run.Errors
				item.Progress = progressPercent(run.Completed, run.Total)
				item.CurrentCheck = run.CurrentCheckTitle
				item.LastRunID = run.ID
				t := run.UpdatedAt
				item.LastCheckedAt = &t
				if rc := riskCountsFromRun(run); len(rc) > 0 {
					item.RiskCounts = rc
				}
			} else if live != nil {
				item.Total = live.total
				item.Completed = live.completed
				item.Progress = progressPercent(live.completed, live.total)
				item.CurrentCheck = live.currentCheckTitle
				item.LastRunID = live.runID
				t := live.updatedAt
				item.LastCheckedAt = &t
			} else if hasJob && snap.progress.Running && snap.assetIDs[a.ID] {
				item.Total = countChecksForAsset(a, snap.checkIDs)
			}
			if live != nil {
				if live.currentCheckTitle != "" {
					item.CurrentCheck = live.currentCheckTitle
				}
				if item.LastRunID == "" {
					item.LastRunID = live.runID
				}
				if live.total > 0 && item.Completed < live.completed {
					item.Completed = live.completed
					item.Progress = progressPercent(live.completed, live.total)
				}
			}
			if hasJob && snap.progress.Running && snap.progress.CurrentAssetID == a.ID {
				if snap.progress.CurrentCheckTitle != "" {
					item.CurrentCheck = snap.progress.CurrentCheckTitle
				}
			}
			out = append(out, item)
			continue
		}
		if run == nil {
			item.AssessmentStatus = statusUnassessed
			item.Total = len(CatalogForAssetType(a.AssetType, a.OS, a.DBType))
			out = append(out, item)
			continue
		}
		item.LastRunID = run.ID
		t := run.UpdatedAt
		if run.FinishedAt != nil {
			t = *run.FinishedAt
		}
		item.LastCheckedAt = &t
		item.Total = run.Total
		item.Completed = run.Completed
		item.Passed = run.Passed
		item.Warnings = run.Warnings
		item.Failed = run.Failed
		item.Errors = run.Errors
		item.Progress = progressPercent(run.Completed, run.Total)
		item.CurrentCheck = run.CurrentCheckTitle
		item.LastError = run.Error
		item.RiskCounts = riskCountsFromRun(run)
		switch {
		case run.Status == "running":
			// A running run with no active job is stale (interrupted).
			item.AssessmentStatus = statusAbnormal
		case run.Status == "failed" || run.Status == "canceled" || run.Conclusion == statusAbnormal:
			item.AssessmentStatus = statusAbnormal
		case run.Status == "done":
			c := run.Conclusion
			if c == "" {
				c = computeConclusion(run.Failed, run.Warnings, run.Errors)
			}
			switch c {
			case statusPass, statusPartial, statusFail:
				item.AssessmentStatus = c
			default:
				item.AssessmentStatus = statusAbnormal
			}
		default:
			item.AssessmentStatus = statusAbnormal
		}
		out = append(out, item)
	}
	return out, nil
}

func riskCountsFromRun(run *model.AssetCheckRun) map[string]int {
	if run == nil {
		return nil
	}
	counts := map[string]int{}
	for _, r := range run.Results {
		switch r.Status {
		case "fail", "warn", "error":
			sev := strings.TrimSpace(r.Severity)
			if sev == "" {
				sev = "medium"
			}
			counts[sev]++
		}
	}
	if len(counts) == 0 {
		return nil
	}
	return counts
}

// Catalog returns the read-only check definitions for the given OS.
func (s *Service) Catalog(os string) []model.CheckDefinition {
	return Catalog(os)
}

// RunAssetAssessment executes the selected read-only checks synchronously on
// one asset and persists the run. Fatal connection/authentication failures are
// recorded as a failed run with conclusion 测评异常 and a nil error; input or
// storage failures return an error.
func (s *Service) RunAssetAssessment(ctx context.Context, asset model.Asset, checkIDs []string, maskOverride *bool, trigger string) (*model.AssetCheckRun, error) {
	return s.runAssetAssessment(ctx, asset, checkIDs, maskOverride, trigger, nil)
}

// RunAssetAssessmentWithProgress is RunAssetAssessment with a per-check progress
// callback used by the chat tool to stream step-by-step progress.
func (s *Service) RunAssetAssessmentWithProgress(ctx context.Context, asset model.Asset, checkIDs []string, maskOverride *bool, trigger string, onProgress func(*model.AssetCheckRun)) (*model.AssetCheckRun, error) {
	return s.runAssetAssessment(ctx, asset, checkIDs, maskOverride, trigger, onProgress)
}

func (s *Service) runAssetAssessment(ctx context.Context, asset model.Asset, checkIDs []string, maskOverride *bool, trigger string, onProgress func(*model.AssetCheckRun)) (*model.AssetCheckRun, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if IsDatabaseAsset(asset) {
		return s.runDatabaseAssessment(ctx, asset, checkIDs, maskOverride, trigger, onProgress)
	}
	if normalizeOS(asset.OS) == "windows" {
		return nil, fmt.Errorf("Windows 资产使用 RDP 本地采集，请点击“开始核查”下载采集脚本，RDP 登录目标机运行后上传 windows-check-result.json")
	}
	specs := resolveChecks(asset.OS, checkIDs)
	if len(specs) == 0 {
		return nil, fmt.Errorf("没有匹配的检查项（os=%s）", normalizeOS(asset.OS))
	}
	policy := s.resolvePolicy(asset.ProjectID, maskOverride)
	mask := policy.Enabled
	var stats sensitive.Stats
	defer func() {
		if s.audit != nil && stats.Total() > 0 {
			s.audit.RecordSanitize("remote_check", asset.ProjectID, "", stats)
		}
	}()
	// maskText runs the text through the local gateway (asset host/user/cred
	// aliases) and the policy's sensitive rules, accumulating audit stats.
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
	now := time.Now()
	run := &model.AssetCheckRun{
		AssetID:    asset.ID,
		AssetName:  asset.Name,
		AssetHost:  asset.Host,
		ProjectID:  asset.ProjectID,
		Status:     "running",
		Trigger:    strings.TrimSpace(trigger),
		Sanitized:  mask,
		Total:      len(specs),
		Results:    []model.AssetCheckResult{},
		StartedAt:  now,
		FinishedAt: nil,
		UpdatedAt:  now,
	}
	if asset.ProjectID != "" {
		if p, err := s.store.GetProject(asset.ProjectID); err == nil {
			run.ProjectName = p.Name
		}
	}
	if err := s.store.SaveAssetCheckRun(run); err != nil {
		return nil, fmt.Errorf("保存远程核查任务失败: %w", err)
	}
	liveID := run.ID
	s.setLive(&liveRun{
		runID:     liveID,
		projectID: asset.ProjectID,
		assetID:   asset.ID,
		assetName: asset.Name,
		total:     len(specs),
		startedAt: run.StartedAt,
		updatedAt: run.StartedAt,
	})
	defer s.clearLive(liveID)

	notify := func() {
		if run.Status == "running" {
			s.updateLive(liveID, func(l *liveRun) {
				l.total = run.Total
				l.completed = run.Completed
				l.currentCheckID = run.CurrentCheckID
				l.currentCheckTitle = run.CurrentCheckTitle
				l.updatedAt = time.Now()
			})
		} else {
			s.clearLive(liveID)
		}
		if onProgress != nil {
			onProgress(run)
		}
	}
	cancelMessage := func() string {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "远程核查任务超时"
		}
		return "用户停止"
	}
	cleanError := func(cause error) string {
		if cause == nil {
			return ""
		}
		if mask {
			return truncateMasked(maskText(cause.Error()))
		}
		return sanitizeErrorString(cause.Error())
	}
	failRun := func(cause error) (*model.AssetCheckRun, error) {
		fin := time.Now()
		run.Status = "failed"
		run.Conclusion = statusAbnormal
		run.RiskLevel = "high"
		if ctx.Err() != nil {
			run.Status = "canceled"
			run.Error = cancelMessage()
		} else {
			run.Error = cleanError(cause)
		}
		run.CurrentCheckID = ""
		run.CurrentCheckTitle = ""
		run.FinishedAt = &fin
		run.UpdatedAt = fin
		if err := s.store.SaveAssetCheckRun(run); err != nil {
			s.clearLive(liveID)
			return nil, fmt.Errorf("保存远程核查结果失败: %w", err)
		}
		notify()
		return run, nil
	}
	if err := ctx.Err(); err != nil {
		return failRun(err)
	}
	client, derr := dialAsset(ctx, asset)
	if derr != nil {
		return failRun(derr)
	}
	defer client.Close()

	for _, spec := range specs {
		if err := ctx.Err(); err != nil {
			return failRun(err)
		}
		run.CurrentCheckID = spec.def.ID
		run.CurrentCheckTitle = spec.def.Title
		notify()
		begin := time.Now()
		out, cmdErr := runSSHCommand(ctx, client, spec.command, spec.timeout)
		if ctx.Err() != nil {
			return failRun(ctx.Err())
		}
		dur := time.Since(begin)
		res := model.AssetCheckResult{
			CheckID:      spec.def.ID,
			Title:        spec.def.Title,
			Category:     spec.def.Category,
			StandardHint: spec.def.StandardHint,
			Severity:     spec.def.RiskLevel,
			DurationMs:   dur.Milliseconds(),
			Output:       out,
		}
		if cmdErr != nil {
			res.Status = "error"
			errText := util.TruncateRunes(strings.Join(strings.Fields(cmdErr.Error()), " "), 300)
			if mask {
				errText = maskText(errText)
			} else {
				errText = safeErr(cmdErr)
			}
			res.Summary = "检查命令执行失败：" + errText
			res.Output = ""
		} else {
			status, summary := spec.eval(out)
			res.Status = normalizeResultStatus(status)
			res.Summary = summary
			if mask {
				res.Output = maskText(res.Output)
				res.Summary = maskText(res.Summary)
			}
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
		run.UpdatedAt = time.Now()
		if err := s.store.SaveAssetCheckRun(run); err != nil {
			s.clearLive(liveID)
			return nil, fmt.Errorf("保存远程核查结果失败: %w", err)
		}
		notify()
	}

	if ctx.Err() != nil {
		return failRun(ctx.Err())
	}
	fin := time.Now()
	run.CurrentCheckID = ""
	run.CurrentCheckTitle = ""
	run.Status = "done"
	run.Conclusion = computeConclusion(run.Failed, run.Warnings, run.Errors)
	run.RiskLevel = computeRiskLevel(run.Failed, run.Warnings, run.Errors)
	run.FinishedAt = &fin
	run.UpdatedAt = fin
	s.clearLive(liveID)
	if docID, err := s.ingestEvidenceWithPolicy(run, asset, policy); err == nil && docID != "" {
		run.EvidenceDocID = docID
	}
	if err := s.store.SaveAssetCheckRun(run); err != nil {
		return nil, fmt.Errorf("保存远程核查结果失败: %w", err)
	}
	notify()
	return run, nil
}

func addStats(dst, src sensitive.Stats) sensitive.Stats {
	dst.Merge(src)
	return dst
}

func truncateMasked(s string) string {
	return util.TruncateRunes(strings.Join(strings.Fields(s), " "), 300)
}

func normalizeResultStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pass", "warn", "fail", "info":
		return strings.ToLower(strings.TrimSpace(status))
	case "error":
		return "error"
	default:
		return "info"
	}
}

func normalizeCheckStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pass", "warn", "fail", "error", "info", "pending", "running":
		return strings.ToLower(strings.TrimSpace(status))
	default:
		return "pending"
	}
}

// ---------- Evidence ingestion ----------

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func statusLabel(status string) string {
	switch status {
	case "pass":
		return "通过"
	case "warn":
		return "警告"
	case "fail":
		return "不符合"
	case "error":
		return "执行异常"
	case "info":
		return "信息"
	default:
		return status
	}
}

func riskLabel(level string) string {
	switch level {
	case "high":
		return "高"
	case "medium":
		return "中"
	case "low":
		return "低"
	case "info":
		return "提示"
	default:
		return level
	}
}

func buildEvidenceMarkdown(run *model.AssetCheckRun, view gateway.AssetView, asset model.Asset) string {
	port := view.Port
	if port <= 0 {
		port = asset.Port
	}
	if port <= 0 {
		port = 22
	}
	assetName := valueOr(view.Name, asset.Name)
	host := valueOr(view.Host, "（未提供）")
	osName := valueOr(view.OS, asset.OS)
	finish := run.UpdatedAt
	if run.FinishedAt != nil {
		finish = *run.FinishedAt
	}
	maskLabel := "未启用（原始输出）"
	if run.Sanitized {
		maskLabel = "已启用（敏感信息已脱敏）"
	}
	if view.Masked {
		maskLabel = "已启用（敏感信息已脱敏；主机与用户名以本地网关别名呈现）"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# 远程只读核查证据 - %s\n\n", assetName)
	fmt.Fprintf(&b, "- 资产名称：%s（ID：%s）\n", assetName, asset.ID)
	fmt.Fprintf(&b, "- 主机地址：%s:%d\n", host, port)
	if strings.TrimSpace(view.Username) != "" {
		fmt.Fprintf(&b, "- 登录用户名：%s\n", view.Username)
	}
	if strings.TrimSpace(view.CredentialRef) != "" {
		fmt.Fprintf(&b, "- 凭据引用：%s（凭据仅保存在服务端，不随证据导出）\n", view.CredentialRef)
	}
	fmt.Fprintf(&b, "- 操作系统：%s\n", normalizeOS(osName))
	if asset.Environment != "" {
		fmt.Fprintf(&b, "- 运行环境：%s\n", asset.Environment)
	}
	fmt.Fprintf(&b, "- 所属项目：%s（ID：%s）\n", run.ProjectName, run.ProjectID)
	fmt.Fprintf(&b, "- 核查触发方式：%s\n", valueOr(run.Trigger, "manual"))
	fmt.Fprintf(&b, "- 核查时间：%s ~ %s\n", run.StartedAt.Format(time.RFC3339), finish.Format(time.RFC3339))
	method := "SSH 只读白名单检查"
	if run.Trigger == "local_collector" {
		method = "Windows 本地采集脚本（只读白名单检查）"
	} else if IsDatabaseAsset(asset) {
		method = strings.ToUpper(valueOr(asset.DBType, "mysql")) + " 数据库只读直连检查"
	}
	fmt.Fprintf(&b, "- 核查方式：%s，共 %d 项（无写操作、无任意命令执行）\n", method, run.Total)
	fmt.Fprintf(&b, "- 敏感数据转换：%s\n", maskLabel)
	fmt.Fprintf(&b, "- 综合结论：%s；风险等级：%s\n", run.Conclusion, riskLabel(run.RiskLevel))
	fmt.Fprintf(&b, "- 统计：通过 %d 项，警告 %d 项，不符合 %d 项，执行异常 %d 项，信息 %d 项\n\n",
		run.Passed, run.Warnings, run.Failed, run.Errors, countInfo(run.Results))

	b.WriteString("## 检查结果汇总\n\n")
	b.WriteString("| 检查项 | 类别 | 状态 | 风险等级 | 说明 |\n|---|---|---|---|---|\n")
	for _, r := range run.Results {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			mdCell(r.Title), mdCell(r.Category), statusLabel(r.Status), mdCell(riskLabel(r.Severity)), mdCell(r.Summary))
	}
	b.WriteString("\n## 检查明细\n\n")
	for i, r := range run.Results {
		fmt.Fprintf(&b, "### %d. %s（%s）\n\n", i+1, r.Title, r.CheckID)
		fmt.Fprintf(&b, "- 状态：%s；风险等级：%s；标准参考：%s\n", statusLabel(r.Status), riskLabel(r.Severity), valueOr(r.StandardHint, "无"))
		fmt.Fprintf(&b, "- 结论摘要：%s\n", r.Summary)
		if out := strings.TrimSpace(r.Output); out != "" {
			fmt.Fprintf(&b, "\n```text\n%s\n```\n", out)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func countInfo(results []model.AssetCheckResult) int {
	n := 0
	for _, r := range results {
		if r.Status == "info" {
			n++
		}
	}
	return n
}

func (s *Service) ingestEvidence(run *model.AssetCheckRun, asset model.Asset) (string, error) {
	policy := s.resolvePolicy(asset.ProjectID, nil)
	policy.Enabled = run.Sanitized
	return s.ingestEvidenceWithPolicy(run, asset, policy)
}

func (s *Service) ingestEvidenceWithPolicy(run *model.AssetCheckRun, asset model.Asset, policy sensitive.Policy) (string, error) {
	var view gateway.AssetView
	if s.gw != nil {
		view = s.gw.ViewForAI(asset, policy)
	} else {
		view = gateway.AssetView{
			AssetID: asset.ID, Name: asset.Name, Host: asset.Host, Port: asset.Port,
			OS: asset.OS, Username: asset.Username, Masked: false,
		}
	}
	text := buildEvidenceMarkdown(run, view, asset)
	if policy.Enabled && s.gw != nil {
		masked, _ := s.gw.MaskText(text, &asset, policy)
		text = masked
	}
	if strings.TrimSpace(text) == "" {
		return "", errors.New("空证据文档")
	}
	docID := util.NewID("doc")
	name := fmt.Sprintf("远程核查证据 - %s", asset.Name)
	filename := fmt.Sprintf("remote-check-%s-%s.md", util.SafeFilename(asset.Name), run.ID)
	uploadPath, err := s.store.SaveUpload(docID, filename, []byte(text))
	if err != nil {
		return "", err
	}
	doc := &model.EvidenceDoc{
		EvidenceMeta: model.EvidenceMeta{
			ID:        docID,
			Name:      name,
			Filename:  util.SafeFilename(filename),
			Type:      "md",
			Size:      int64(len(text)),
			Source:    "remote_check",
			ProjectID: asset.ProjectID,
			AssetID:   asset.ID,
		},
		Text:   text,
		Chunks: retrieval.ChunkText(text, 1000, 120),
	}
	if err := s.store.SaveEvidence(doc); err != nil {
		s.store.RemoveUpload(uploadPath)
		return "", err
	}
	s.appendProjectDoc(asset.ProjectID, docID)
	if s.retr != nil {
		s.retr.Invalidate()
	}
	return docID, nil
}

func (s *Service) appendProjectDoc(projectID, docID string) {
	if projectID == "" || docID == "" {
		return
	}
	s.docMu.Lock()
	defer s.docMu.Unlock()
	p, err := s.store.GetProject(projectID)
	if err != nil {
		return
	}
	for _, id := range p.DocIDs {
		if id == docID {
			return
		}
	}
	p.DocIDs = append(p.DocIDs, docID)
	_ = s.store.SaveProject(p)
}

// ---------- Project background job tracker ----------

func (s *Service) snapshots() map[string]jobSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]jobSnapshot, len(s.jobs))
	for pid, j := range s.jobs {
		ids := make(map[string]bool, len(j.assetIDs))
		for id := range j.assetIDs {
			ids[id] = true
		}
		out[pid] = jobSnapshot{
			progress: cloneProgress(j.progress),
			assetIDs: ids,
			checkIDs: append([]string{}, j.checkIDs...),
		}
	}
	return out
}

func (s *Service) updateJob(projectID, jobID string, fn func(*projectJob)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.jobs[projectID]
	if j == nil || j.progress.JobID != jobID {
		return
	}
	fn(j)
}

func (s *Service) setLive(l *liveRun) {
	if l == nil || l.runID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.live[l.runID] = l
}

func (s *Service) updateLive(runID string, fn func(*liveRun)) {
	if runID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.live[runID]; l != nil {
		fn(l)
		l.updatedAt = time.Now()
	}
}

func (s *Service) clearLive(runID string) {
	if runID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.live, runID)
}

func (s *Service) liveSnapshotsByAsset() map[string]*liveRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]*liveRun, len(s.live))
	for _, l := range s.live {
		c := cloneLiveRun(l)
		if prev := out[c.assetID]; prev == nil || c.updatedAt.After(prev.updatedAt) {
			out[c.assetID] = c
		}
	}
	return out
}

// ActiveStatus returns a copy of the current (or most recent) project
// assessment job progress. Synchronous runs register live progress so callers
// observe running state while a chat-triggered run is executing. If the
// project has never been started it returns a zero AssessmentProgress with
// Running=false.
func (s *Service) ActiveStatus(projectID string) model.AssessmentProgress {
	s.mu.Lock()
	defer s.mu.Unlock()
	j := s.jobs[projectID]
	if j != nil && j.progress.Running {
		return cloneProgress(j.progress)
	}
	var cur *liveRun
	assets := map[string]bool{}
	totalChecks := 0
	completedChecks := 0
	var earliest time.Time
	for _, l := range s.live {
		if l.projectID != projectID {
			continue
		}
		assets[l.assetID] = true
		totalChecks += l.total
		completedChecks += l.completed
		if earliest.IsZero() || l.startedAt.Before(earliest) {
			earliest = l.startedAt
		}
		if cur == nil || l.updatedAt.After(cur.updatedAt) || (l.updatedAt.Equal(cur.updatedAt) && l.startedAt.Before(cur.startedAt)) {
			cur = l
		}
	}
	if cur != nil {
		start := earliest
		if start.IsZero() {
			start = cur.startedAt
		}
		prog := model.AssessmentProgress{
			Running:           true,
			JobID:             "live:" + cur.runID,
			ProjectID:         projectID,
			TotalAssets:       len(assets),
			TotalChecks:       totalChecks,
			CurrentAssetID:    cur.assetID,
			CurrentAssetName:  cur.assetName,
			CurrentCheckID:    cur.currentCheckID,
			CurrentCheckTitle: cur.currentCheckTitle,
			CompletedChecks:   completedChecks,
			Percent:           progressPercent(completedChecks, totalChecks),
			StartedAt:         &start,
		}
		if cur.currentCheckTitle != "" {
			prog.Label = fmt.Sprintf("正在测评 %s：%s（%d/%d）", cur.assetName, cur.currentCheckTitle, cur.completed, cur.total)
		} else {
			prog.Label = fmt.Sprintf("正在测评 %s（%d/%d）", cur.assetName, cur.completed, cur.total)
		}
		return prog
	}
	if j == nil {
		return model.AssessmentProgress{Running: false}
	}
	return cloneProgress(j.progress)
}

// StartProjectAssessment starts an asynchronous assessment job over the
// selected assets (default: all enabled assets of the project). Assets are
// processed sequentially; a fatal error on one asset does not stop the others.
func (s *Service) StartProjectAssessment(projectID string, assetIDs, checkIDs []string, maskOverride *bool, trigger string) (string, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return "", errors.New("project_id 不能为空")
	}
	project, err := s.store.GetProject(projectID)
	if err != nil {
		return "", fmt.Errorf("未找到项目: %s", projectID)
	}
	assets, err := s.store.ListAssets()
	if err != nil {
		return "", err
	}
	var selected []model.Asset
	if len(assetIDs) > 0 {
		byID := map[string]model.Asset{}
		for _, a := range assets {
			byID[a.ID] = a
		}
		seen := map[string]bool{}
		for _, rawID := range assetIDs {
			id := strings.TrimSpace(rawID)
			if id == "" || seen[id] {
				continue
			}
			a, ok := byID[id]
			if !ok {
				return "", fmt.Errorf("未找到资产: %s", id)
			}
			if a.ProjectID != projectID {
				return "", fmt.Errorf("资产 %s 不属于该项目", a.Name)
			}
			if !a.Enabled {
				continue
			}
			seen[id] = true
			selected = append(selected, a)
		}
	} else {
		for _, a := range assets {
			if a.ProjectID == projectID && a.Enabled {
				selected = append(selected, a)
			}
		}
	}
	if len(selected) == 0 {
		return "", errors.New("项目下没有可测评的资产，请先在资产核查中添加并启用服务器资产")
	}
	totalChecks := 0
	for _, a := range selected {
		n := countChecksForAsset(a, checkIDs)
		if n == 0 {
			return "", fmt.Errorf("检查项不适用于资产 %s（资产类型：%s，操作系统：%s，数据库类型：%s）", a.Name, a.AssetType, normalizeOS(a.OS), a.DBType)
		}
		totalChecks += n
	}
	jobID := util.NewID("job")
	s.mu.Lock()
	if existing := s.jobs[projectID]; existing != nil && existing.progress.Running {
		s.mu.Unlock()
		return "", errors.New("该项目已有测评任务正在进行中，请等待完成后再试")
	}
	now := time.Now()
	job := &projectJob{
		progress: model.AssessmentProgress{
			Running:     true,
			JobID:       jobID,
			ProjectID:   projectID,
			TotalAssets: len(selected),
			TotalChecks: totalChecks,
			StartedAt:   &now,
			Label:       fmt.Sprintf("开始测评 %d 台资产", len(selected)),
		},
		assetIDs: map[string]bool{},
		checkIDs: append([]string{}, checkIDs...),
	}
	for _, a := range selected {
		job.assetIDs[a.ID] = true
	}
	s.jobs[projectID] = job
	s.mu.Unlock()

	go s.runProjectJob(jobID, projectID, project.Name, selected, checkIDs, maskOverride, trigger)
	return jobID, nil
}

func (s *Service) runProjectJob(jobID, projectID, projectName string, assets []model.Asset, checkIDs []string, maskOverride *bool, trigger string) {
	timeout := time.Duration(len(assets))*2*time.Minute + 5*time.Minute
	if timeout > 30*time.Minute {
		timeout = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	completedAssets := 0
	completedChecks := 0
	lastErr := ""
	for _, a := range assets {
		if ctx.Err() != nil {
			lastErr = "测评任务超时或已取消"
			break
		}
		s.updateJob(projectID, jobID, func(j *projectJob) {
			j.progress.CurrentAssetID = a.ID
			j.progress.CurrentAssetName = a.Name
			j.progress.CurrentCheckID = ""
			j.progress.CurrentCheckTitle = ""
			j.progress.Label = fmt.Sprintf("正在测评 %s（%d/%d 台）", a.Name, completedAssets+1, len(assets))
		})
		total := countChecksForAsset(a, checkIDs)
		baseCompleted := completedChecks
		run, err := s.runAssetAssessment(ctx, a, checkIDs, maskOverride, trigger, func(r *model.AssetCheckRun) {
			s.updateJob(projectID, jobID, func(j *projectJob) {
				j.progress.CurrentAssetID = a.ID
				j.progress.CurrentAssetName = a.Name
				j.progress.CurrentCheckID = r.CurrentCheckID
				j.progress.CurrentCheckTitle = r.CurrentCheckTitle
				done := baseCompleted + r.Completed
				if r.Status == "failed" || r.Status == "canceled" {
					done = baseCompleted + total
				}
				j.progress.CompletedChecks = done
				if j.progress.TotalChecks > 0 {
					j.progress.Percent = progressPercent(done, j.progress.TotalChecks)
				}
				switch r.Status {
				case "failed":
					j.progress.Label = fmt.Sprintf("资产 %s 测评异常：%s", a.Name, r.Error)
				case "done":
					j.progress.Label = fmt.Sprintf("已完成资产 %s：%s", a.Name, r.Conclusion)
				default:
					if r.CurrentCheckTitle != "" {
						j.progress.Label = fmt.Sprintf("正在测评 %s：%s（%d/%d）", a.Name, r.CurrentCheckTitle, r.Completed, r.Total)
					}
				}
			})
		})
		if err != nil {
			lastErr = safeErr(err)
		} else if run != nil {
			completedAssets++
			if run.Status == "failed" {
				lastErr = run.Error
			}
		}
		completedChecks = baseCompleted + total
		s.updateJob(projectID, jobID, func(j *projectJob) {
			j.progress.CompletedAssets = completedAssets
			j.progress.CompletedChecks = completedChecks
			if j.progress.TotalChecks > 0 {
				j.progress.Percent = progressPercent(completedChecks, j.progress.TotalChecks)
			}
			j.progress.CurrentCheckID = ""
			j.progress.CurrentCheckTitle = ""
		})
	}

	s.updateJob(projectID, jobID, func(j *projectJob) {
		fin := time.Now()
		j.progress.Running = false
		j.progress.FinishedAt = &fin
		j.progress.CurrentAssetID = ""
		j.progress.CurrentAssetName = ""
		j.progress.CurrentCheckID = ""
		j.progress.CurrentCheckTitle = ""
		j.progress.CompletedAssets = completedAssets
		j.progress.CompletedChecks = completedChecks
		if j.progress.TotalChecks > 0 {
			j.progress.Percent = progressPercent(completedChecks, j.progress.TotalChecks)
		}
		if ctx.Err() != nil {
			j.progress.Error = "测评任务超时或已取消"
			j.progress.Label = "测评任务已中止"
		} else if lastErr != "" {
			j.progress.Error = lastErr
			j.progress.Label = fmt.Sprintf("测评结束（存在异常）：%d/%d 台资产完成", completedAssets, len(assets))
		} else {
			j.progress.Label = fmt.Sprintf("测评完成：%d 台资产", completedAssets)
		}
	})
}

// ---------- Run history ----------

// ListRuns returns persisted runs filtered by project and/or asset, newest
// first, up to limit (default 20, max 200).
func (s *Service) ListRuns(projectID, assetID string, limit int) ([]model.AssetCheckRun, error) {
	runs, err := s.store.ListAssetRuns()
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	out := make([]model.AssetCheckRun, 0, limit)
	for _, r := range runs {
		if projectID != "" && r.ProjectID != projectID {
			continue
		}
		if assetID != "" && r.AssetID != assetID {
			continue
		}
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// GetRun returns one persisted run by ID.
func (s *Service) GetRun(id string) (*model.AssetCheckRun, error) {
	return s.store.GetAssetCheckRun(id)
}
