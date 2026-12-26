package mcpsystem

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"data-security-assessor/internal/access"
	"data-security-assessor/internal/asset"
	"data-security-assessor/internal/gateway"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/store"
)

type rpcRequest struct {
	JSONRPC string
	ID      json.RawMessage
	Method  string
	Params  json.RawMessage
}
type rpcError struct {
	Code    int
	Message string
}
type rpcResponse struct {
	JSONRPC string
	ID      json.RawMessage
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type Server struct {
	st      *store.Store
	assets  *asset.Service
	gw      *gateway.Gateway
	dataDir string
}

func New(dataDir string) (*Server, error) {
	st, err := store.New(dataDir)
	if err != nil {
		return nil, fmt.Errorf("init store: %w", err)
	}
	return &Server{
		st: st, assets: asset.New(st, retrieval.New(st)),
		gw: gateway.New(st), dataDir: dataDir,
	}, nil
}

func RunStdio(ctx context.Context, dataDir string) error {
	srv, err := New(dataDir)
	if err != nil {
		return err
	}
	return srv.Serve(ctx, os.Stdin, os.Stdout)
}

func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	enc := json.NewEncoder(w)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		resp := s.handle(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *Server) handle(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "hengjian-system-tools", "version": "1.0.0"},
		}}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": s.toolDefs()}}
	case "tools/call":
		var p struct {
			Name      string
			Arguments json.RawMessage
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		text, isErr := s.callTool(ctx, p.Name, p.Arguments)
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
			"isError": isErr,
		}}
	default:
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found: " + req.Method}}
	}
}

func (s *Server) callTool(ctx context.Context, name string, raw json.RawMessage) (string, bool) {
	caller := access.Extract(raw)
	switch name {
	case "system_get_overview":
		return s.systemOverview(raw, caller)
	case "list_all_assets":
		return s.listAllAssets(raw, caller)
	case "get_asset_summary":
		return s.getAssetSummary(raw, caller)
	case "list_recent_runs":
		return s.listRecentRuns(raw, caller)
	case "get_project_coverage":
		return s.getProjectCoverage(raw, caller)
	default:
		return errJSON("未知工具：" + name), true
	}
}

func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, 0, len(required))
		for _, r := range required {
			req = append(req, r)
		}
		s["required"] = req
	}
	return s
}

func (s *Server) toolDefs() []map[string]any {
	return []map[string]any{
		{"name": "system_get_overview", "description": "获取系统总览统计：项目数、资产数、记录数、报告数、智能体会话、MCP 服务与技能数量。",
			"inputSchema": obj(map[string]any{})},
		{"name": "list_all_assets", "description": "列出全部资产的汇总（含服务器、终端、数据库），可按项目和资产类型过滤；不返回主机地址和凭据。",
			"inputSchema": obj(map[string]any{
				"project_id": map[string]any{"type": "string", "description": "可选，项目 ID"},
				"asset_type": map[string]any{"type": "string", "description": "可选：server / database / network / application / terminal / other"},
			})},
		{"name": "get_asset_summary", "description": "查询单个资产的测评状态、检查总数、最近一次核查通过/警告/不符合/异常统计与上次失败原因，不返回主机地址和凭据。",
			"inputSchema": obj(map[string]any{"asset_id": map[string]any{"type": "string", "description": "资产 ID"}}, "asset_id")},
		{"name": "list_recent_runs", "description": "列出指定资产的最近 N 次核查记录摘要（结论、通过/警告/不符合/异常统计、时间、证据文档 ID）。",
			"inputSchema": obj(map[string]any{
				"asset_id": map[string]any{"type": "string", "description": "资产 ID"},
				"limit":    map[string]any{"type": "integer", "description": "返回数量，默认 5，最大 20"},
			}, "asset_id")},
		{"name": "get_project_coverage", "description": "查看项目测评指标覆盖率：标准指标总数、已生成记录数、各结论分布、至少有一次核查的资产数等。",
			"inputSchema": obj(map[string]any{"project_id": map[string]any{"type": "string", "description": "项目 ID"}}, "project_id")},
	}
}

func errJSON(msg string) string { b, _ := json.Marshal(map[string]any{"error": msg}); return string(b) }
func jsonText(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return errJSON(err.Error())
	}
	return string(b)
}
func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return nil
	}
	return json.Unmarshal(raw, v)
}

func (s *Server) recordVisible(c access.Caller, projectID, owner string) bool {
	if c.Full() {
		return true
	}
	if strings.TrimSpace(projectID) != "" {
		return access.CanAccessProject(s.st, c, projectID)
	}
	return owner != "" && owner == c.Username
}

func (s *Server) systemOverview(_ json.RawMessage, caller access.Caller) (string, bool) {
	allProjects, _ := s.st.ListProjects()
	allAssets, _ := s.assets.ListLedger("")
	allRecords, _ := s.st.ListRecords()
	allReports, _ := s.st.ListReports()
	allSessions, _ := s.st.ListSessions()
	mcp, _ := s.st.ListMCP()
	sensitiveCfg, _ := s.st.GetConfig()
	projects := make([]model.Project, 0, len(allProjects))
	for _, p := range allProjects {
		if access.CanAccessProject(s.st, caller, p.ID) {
			projects = append(projects, p)
		}
	}
	records := make([]model.AssessmentRecord, 0, len(allRecords))
	for _, r := range allRecords {
		if s.recordVisible(caller, r.ProjectID, r.OwnerID) {
			records = append(records, r)
		}
	}
	reports := make([]model.Report, 0, len(allReports))
	for _, r := range allReports {
		if s.recordVisible(caller, r.ProjectID, r.OwnerID) {
			reports = append(reports, r)
		}
	}
	sessions := make([]model.SessionMeta, 0, len(allSessions))
	for _, se := range allSessions {
		if s.recordVisible(caller, se.ProjectID, se.OwnerID) {
			sessions = append(sessions, se)
		}
	}
	var total, totalAssessed, passed, warn, fail, abnormal int
	byType := map[string]int{}
	for _, a := range allAssets {
		if !access.CanAccessProject(s.st, caller, a.ProjectID) {
			continue
		}
		total++
		switch a.AssessmentStatus {
		case "符合":
			passed++
			totalAssessed++
		case "部分符合":
			warn++
			totalAssessed++
		case "不符合":
			fail++
			totalAssessed++
		case "测评异常":
			abnormal++
			totalAssessed++
		case "测评中":
			totalAssessed++
		default:
		}
		byType[a.AssetType]++
	}
	out := map[string]any{
		"projects":           len(projects),
		"assets":             total,
		"assets_assessed":    totalAssessed,
		"assets_by_status":   map[string]any{"符合": passed, "部分符合": warn, "不符合": fail, "测评异常": abnormal, "未测评": total - totalAssessed},
		"assets_by_type":     byType,
		"assessment_records": len(records),
		"reports":            len(reports),
		"sessions":           len(sessions),
		"mcp_servers":        len(mcp),
		"skills":             countSkills(s.st),
		"sensitive_enabled":  model.SensitiveSanitizeEnabled(sensitiveCfg),
		"time":               time.Now().Format(time.RFC3339),
	}
	if caller.Full() {
		out["data_dir"] = s.dataDir
	}
	return jsonText(out), false
}

func countSkills(st *store.Store) int {
	skillsPath := filepath.Join(st.Dir(), "skills")
	entries, err := os.ReadDir(skillsPath)
	if err != nil {
		return 0
	}
	return len(entries)
}

func (s *Server) listAllAssets(raw json.RawMessage, caller access.Caller) (string, bool) {
	var in struct {
		ProjectID string `json:"project_id"`
		AssetType string `json:"asset_type"`
	}
	_ = decodeArgs(raw, &in)
	items, err := s.assets.ListLedger(strings.TrimSpace(in.ProjectID))
	if err != nil {
		return errJSON("读取资产失败：" + err.Error()), true
	}
	out := make([]map[string]any, 0)
	filterType := strings.ToLower(strings.TrimSpace(in.AssetType))
	for _, it := range items {
		if !access.CanAccessProject(s.st, caller, it.ProjectID) {
			continue
		}
		if filterType != "" && strings.ToLower(strings.TrimSpace(it.AssetType)) != filterType {
			continue
		}
		out = append(out, map[string]any{
			"asset_id": it.ID, "name": it.Name, "asset_type": it.AssetType,
			"db_type": it.DBType, "os": it.OS, "port": it.Port,
			"project_id": it.ProjectID, "project_name": it.ProjectName,
			"assessment_status": it.AssessmentStatus,
			"total_checks":      it.Total, "completed": it.Completed,
			"passed": it.Passed, "warnings": it.Warnings, "failed": it.Failed, "errors": it.Errors,
			"last_checked_at": it.LastCheckedAt, "last_error": it.LastError,
			"enabled": it.Enabled,
		})
	}
	return jsonText(map[string]any{"total": len(out), "assets": out}), false
}

func (s *Server) getAssetSummary(raw json.RawMessage, caller access.Caller) (string, bool) {
	var in struct {
		AssetID string `json:"asset_id"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	id := strings.TrimSpace(in.AssetID)
	if id == "" {
		return errJSON("asset_id 不能为空"), true
	}
	a, err := s.st.GetAsset(id)
	if err != nil || !access.CanAccessAsset(s.st, caller, a) {
		return errJSON("未找到资产：" + id), true
	}
	masked := model.MaskAsset(*a)
	item := s.ledgerItem(masked)
	policy := gateway.ResolvePolicy(s.st, model.AppConfig{}, item.ProjectID)
	view := s.gw.ViewForAI(masked, policy)
	return jsonText(map[string]any{
		"asset_id": item.ID, "name": item.Name, "asset_type": item.AssetType,
		"db_type": item.DBType, "os": item.OS, "port": item.Port,
		"project_id": item.ProjectID, "project_name": item.ProjectName,
		"environment": item.Environment, "criticality": item.Criticality,
		"owner": item.Owner, "department": item.Department,
		"enabled":           item.Enabled,
		"assessment_status": item.AssessmentStatus,
		"total_checks":      item.Total, "completed": item.Completed,
		"passed": item.Passed, "warnings": item.Warnings, "failed": item.Failed, "errors": item.Errors,
		"last_run_id": item.LastRunID, "last_checked_at": item.LastCheckedAt,
		"last_error": item.LastError,
		"host_alias": view.Host, "username_alias": view.Username,
		"credential_configured": item.HasPassword || item.HasPrivateKey,
	}), false
}

func (s *Server) ledgerItem(a model.Asset) model.AssetLedgerItem {
	if s.assets != nil {
		if items, err := s.assets.ListLedger(a.ProjectID); err == nil {
			for _, it := range items {
				if it.ID == a.ID {
					return it
				}
			}
		}
	}
	total := 0
	if s.assets != nil {
		total = len(s.assets.CatalogForAsset(a))
	}
	return model.AssetLedgerItem{Asset: a, AssessmentStatus: "未测评", Total: total}
}

func (s *Server) listRecentRuns(raw json.RawMessage, caller access.Caller) (string, bool) {
	var in struct {
		AssetID string `json:"asset_id"`
		Limit   int    `json:"limit"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	assetID := strings.TrimSpace(in.AssetID)
	if assetID == "" {
		return errJSON("asset_id 不能为空"), true
	}
	if a, aerr := s.st.GetAsset(assetID); aerr != nil || !access.CanAccessAsset(s.st, caller, a) {
		return errJSON("未找到资产：" + assetID), true
	}
	if in.Limit <= 0 || in.Limit > 20 {
		in.Limit = 5
	}
	runs, err := s.assets.ListRuns("", assetID, in.Limit)
	if err != nil {
		return errJSON("读取核查记录失败：" + err.Error()), true
	}
	out := make([]map[string]any, 0, len(runs))
	policy := gateway.ResolvePolicy(s.st, model.AppConfig{}, "")
	for _, r := range runs {
		masked := sensitive.MaskText(r.Error)
		if s.gw != nil && policy.Enabled && masked == r.Error {
			masked, _ = s.gw.MaskText(masked, &model.Asset{ID: r.AssetID}, policy)
		}
		var t *time.Time
		if r.FinishedAt != nil {
			t = r.FinishedAt
		}
		out = append(out, map[string]any{
			"run_id": r.ID, "asset_id": r.AssetID, "asset_name": r.AssetName,
			"status": r.Status, "conclusion": r.Conclusion, "risk_level": r.RiskLevel,
			"total": r.Total, "completed": r.Completed, "passed": r.Passed,
			"warnings": r.Warnings, "failed": r.Failed, "errors": r.Errors,
			"evidence_doc_id": r.EvidenceDocID, "error": masked,
			"started_at": r.StartedAt, "finished_at": t,
		})
	}
	return jsonText(map[string]any{"total": len(out), "runs": out}), false
}

func (s *Server) getProjectCoverage(raw json.RawMessage, caller access.Caller) (string, bool) {
	var in struct {
		ProjectID string `json:"project_id"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	pid := strings.TrimSpace(in.ProjectID)
	if pid == "" {
		return errJSON("project_id 不能为空"), true
	}
	prj, perr := s.st.GetProject(pid)
	if perr != nil || !access.CanAccessProject(s.st, caller, pid) {
		return errJSON("未找到项目：" + pid), true
	}
	sid := strings.TrimSpace(prj.StandardID)
	standardTotal := 0
	if sid != "" {
		if std, serr := s.st.GetStandard(sid); serr == nil {
			standardTotal = len(std.Indicators)
		}
	}
	all, _ := s.st.ListRecords()
	records := 0
	byConclusion := map[string]int{}
	for _, r := range all {
		if r.ProjectID == pid {
			records++
			byConclusion[r.Conclusion]++
		}
	}
	assets, _ := s.assets.ListLedger(pid)
	assetCount := len(assets)
	assessed := 0
	runsOk := 0
	for _, a := range assets {
		if a.LastCheckedAt != nil {
			assessed++
		}
		if a.AssessmentStatus == "符合" || a.AssessmentStatus == "部分符合" || a.AssessmentStatus == "不符合" {
			runsOk++
		}
	}
	coverage := 0
	if standardTotal > 0 {
		coverage = records * 100 / standardTotal
	}
	return jsonText(map[string]any{
		"project_id": pid, "project_name": prj.Name,
		"standard_id": sid, "standard_name": prj.StandardName,
		"standard_indicators": standardTotal,
		"assessment_records":  records, "record_coverage_pct": coverage,
		"records_by_conclusion": byConclusion,
		"asset_count":           assetCount, "assets_assessed": assessed,
		"assets_with_run_results": runsOk,
	}), false
}
