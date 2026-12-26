// Package mcphost implements the built-in stdio MCP server for Linux host
// read-only SSH checks (same binary with -mcp=host).
package mcphost

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"data-security-assessor/internal/access"
	"data-security-assessor/internal/asset"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/store"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type Server struct {
	st     *store.Store
	assets *asset.Service
}

func New(dataDir string) (*Server, error) {
	st, err := store.New(dataDir)
	if err != nil {
		return nil, fmt.Errorf("init store: %w", err)
	}
	return &Server{st: st, assets: asset.New(st, retrieval.New(st))}, nil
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
			"serverInfo":      map[string]any{"name": "hengjian-host-tools", "version": "1.0.0"},
		}}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": toolDefs()}}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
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

var assetIDProp = map[string]any{
	"type":        "string",
	"description": "资产 ID（来自 list_host_assets 或 list_assets）",
}

func schema(props map[string]any, required ...string) map[string]any {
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

func toolDefs() []map[string]any {
	one := func(name, desc string) map[string]any {
		return map[string]any{"name": name, "description": desc, "inputSchema": schema(map[string]any{"asset_id": assetIDProp}, "asset_id")}
	}
	return []map[string]any{
		{"name": "list_host_assets", "description": "列出已登记的主机/终端资产（Linux/Windows），返回资产 ID、名称、操作系统、类型、项目、端口与测评状态；不返回主机地址、用户名或凭据。",
			"inputSchema": schema(map[string]any{"project_id": map[string]any{"type": "string", "description": "可选，项目 ID"}})},
		{"name": "list_host_checks", "description": "列出主机检查项目录与 Linux 分组（system/identity/access/network/audit/intrusion/malware/trusted/data/backup/database/middleware/all）。",
			"inputSchema": schema(map[string]any{"os": map[string]any{"type": "string", "description": "操作系统：linux（默认）或 windows"}})},
		one("test_host_connection", "测试主机资产连接（Linux 为 SSH，Windows 为端口连通性），不执行检查，不返回凭据。"),
		one("host_get_system_info", "采集 Linux 主机名称、操作系统版本、内核版本与运行时间。"),
		one("host_check_accounts", "检查 Linux 账号与身份鉴别：口令策略、UID 0、空口令、登录失败锁定、会话超时。"),
		one("host_check_access", "检查 Linux 访问控制：SSH 配置、关键文件权限、sudo 免密、SELinux/AppArmor、计划任务权限。"),
		one("host_check_network", "检查 Linux 网络访问控制：防火墙、监听端口、SSH、内核网络参数。"),
		one("host_check_audit", "检查 Linux 安全审计：auditd/rsyslog、NTP 时间同步、日志留存与远程日志。"),
		one("host_check_intrusion", "检查 Linux 入侵防范：系统补丁、监听端口、内核加固、文件完整性、容器运行环境。"),
		one("host_check_malware", "检查 Linux 恶意代码与 EDR/防病毒防护。"),
		one("host_check_trusted", "检查 Linux 可信验证：UEFI Secure Boot/TPM 与文件完整性。"),
		one("host_check_data_protection", "检查 Linux 数据保密与剩余信息保护：磁盘加密、swap/core dump 等。"),
		one("host_check_backup", "检查 Linux 数据备份与恢复配置。"),
		one("host_check_database", "检查 Linux 主机的本地数据库服务与配置（MySQL/MariaDB、PostgreSQL、Redis、MongoDB）。"),
		one("host_check_middleware", "检查 Linux 主机 Web 中间件配置（Nginx/Apache/Tomcat）。"),
		one("host_check_ports", "列出 Linux 主机监听端口并标识对全网卡开放的高风险端口。"),
		{"name": "host_check_security", "description": "按分组或检查项执行 Linux 主机只读核查（不保存核查记录）；如需保存核查记录和证据请调用内置 run_asset_assessment。",
			"inputSchema": schema(map[string]any{
				"asset_id":  assetIDProp,
				"groups":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选分组：system、identity、access、network、audit、intrusion、malware、trusted、data、backup、database、middleware；不传则执行全部"},
				"check_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选，指定检查项 ID（来自 list_host_checks）"},
			}, "asset_id")},
	}
}

func (s *Server) callTool(ctx context.Context, name string, raw json.RawMessage) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	switch name {
	case "list_host_assets":
		return s.listHostAssets(raw)
	case "list_host_checks":
		return s.listHostChecks(raw)
	case "test_host_connection":
		return s.testConnection(ctx, raw)
	case "host_get_system_info":
		return s.runIDs(ctx, raw, []string{"linux_host_info"}, "system")
	case "host_check_accounts":
		return s.runGroup(ctx, raw, "identity")
	case "host_check_access":
		return s.runGroup(ctx, raw, "access")
	case "host_check_network":
		return s.runGroup(ctx, raw, "network")
	case "host_check_audit":
		return s.runGroup(ctx, raw, "audit")
	case "host_check_intrusion":
		return s.runGroup(ctx, raw, "intrusion")
	case "host_check_malware":
		return s.runGroup(ctx, raw, "malware")
	case "host_check_trusted":
		return s.runGroup(ctx, raw, "trusted")
	case "host_check_data_protection":
		return s.runGroup(ctx, raw, "data")
	case "host_check_backup":
		return s.runGroup(ctx, raw, "backup")
	case "host_check_database":
		return s.runGroup(ctx, raw, "database")
	case "host_check_middleware":
		return s.runGroup(ctx, raw, "middleware")
	case "host_check_ports":
		return s.runIDs(ctx, raw, []string{"linux_listening_ports"}, "network")
	case "host_check_security":
		return s.runSecurity(ctx, raw)
	default:
		return errJSON("未知工具：" + name), true
	}
}

func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return nil
	}
	return json.Unmarshal(raw, v)
}
func jsonText(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return errJSON(err.Error())
	}
	return string(b)
}
func errJSON(msg string) string {
	return jsonText(map[string]any{"error": msg})
}

func (s *Server) hostAsset(id string, raw json.RawMessage) (*model.Asset, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("asset_id 不能为空")
	}
	a, err := s.st.GetAsset(id)
	if err != nil || !access.CanAccessAsset(s.st, access.Extract(raw), a) {
		return nil, fmt.Errorf("未找到资产：%s", id)
	}
	if asset.IsDatabaseAsset(*a) {
		return nil, fmt.Errorf("资产 %s 是数据库类型，请使用 mcp__database__ 工具", id)
	}
	return a, nil
}

func (s *Server) listHostAssets(raw json.RawMessage) (string, bool) {
	var in struct {
		ProjectID string `json:"project_id"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	items, err := s.assets.ListLedger(strings.TrimSpace(in.ProjectID))
	if err != nil {
		return errJSON("读取资产失败：" + err.Error()), true
	}
	caller := access.Extract(raw)
	out := make([]map[string]any, 0)
	for _, it := range items {
		if !access.CanAccessProject(s.st, caller, it.ProjectID) || asset.IsDatabaseAsset(it.Asset) {
			continue
		}
		out = append(out, map[string]any{
			"asset_id": it.ID, "name": it.Name, "os": it.OS, "asset_type": it.AssetType,
			"port": it.Port, "project_id": it.ProjectID, "project_name": it.ProjectName,
			"assessment_status": it.AssessmentStatus, "total_checks": it.Total,
			"completed": it.Completed, "passed": it.Passed, "warnings": it.Warnings,
			"failed": it.Failed, "errors": it.Errors, "last_error": it.LastError,
			"enabled": it.Enabled,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return fmt.Sprint(out[i]["name"]) < fmt.Sprint(out[j]["name"]) })
	return jsonText(map[string]any{"total": len(out), "assets": out}), false
}

func (s *Server) listHostChecks(raw json.RawMessage) (string, bool) {
	var in struct {
		OS string `json:"os"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	osName := strings.ToLower(strings.TrimSpace(in.OS))
	if osName != "windows" {
		osName = "linux"
	}
	checks := asset.Catalog(osName)
	resp := map[string]any{"os": osName, "total": len(checks), "checks": checks}
	if osName == "linux" {
		resp["groups"] = asset.HostCheckGroups()
	}
	return jsonText(resp), false
}

func (s *Server) testConnection(ctx context.Context, raw json.RawMessage) (string, bool) {
	var in struct {
		AssetID string `json:"asset_id"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	a, err := s.hostAsset(in.AssetID, raw)
	if err != nil {
		return errJSON(err.Error()), true
	}
	msg, latency, terr := s.assets.TestConnection(*a)
	out := map[string]any{
		"asset_id": a.ID, "asset_name": a.Name, "os": a.OS,
		"ok": terr == nil, "message": msg, "latency_ms": latency.Milliseconds(),
	}
	if terr != nil {
		out["error"] = terr.Error()
		out["message"] = terr.Error()
	}
	return jsonText(out), false
}

func (s *Server) runGroup(ctx context.Context, raw json.RawMessage, group string) (string, bool) {
	ids := asset.HostCheckIDsForGroup(group)
	if len(ids) == 0 {
		return errJSON("未找到主机检查分组：" + group), true
	}
	return s.runIDs(ctx, raw, ids, group)
}

func (s *Server) runIDs(ctx context.Context, raw json.RawMessage, ids []string, group string) (string, bool) {
	var in struct {
		AssetID string `json:"asset_id"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	a, err := s.hostAsset(in.AssetID, raw)
	if err != nil {
		return errJSON(err.Error()), true
	}
	info, ierr := s.assets.InspectHost(ctx, *a, ids)
	if ierr != nil {
		return errJSON("主机检查失败：" + ierr.Error()), false
	}
	return jsonText(map[string]any{
		"asset_id": info.AssetID, "asset_name": info.AssetName, "os": info.OS,
		"group": group, "checks": info.Checks,
	}), false
}

func (s *Server) runSecurity(ctx context.Context, raw json.RawMessage) (string, bool) {
	var in struct {
		AssetID  string   `json:"asset_id"`
		Groups   []string `json:"groups"`
		CheckIDs []string `json:"check_ids"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	a, err := s.hostAsset(in.AssetID, raw)
	if err != nil {
		return errJSON(err.Error()), true
	}
	var ids []string
	if len(in.CheckIDs) > 0 {
		ids = append(ids, in.CheckIDs...)
	} else if len(in.Groups) > 0 {
		seen := map[string]bool{}
		for _, g := range in.Groups {
			for _, id := range asset.HostCheckIDsForGroup(g) {
				if !seen[id] {
					seen[id] = true
					ids = append(ids, id)
				}
			}
		}
	}
	if len(ids) == 0 && (len(in.Groups) > 0 || len(in.CheckIDs) > 0) {
		return errJSON("未找到匹配的主机检查分组或检查项，请先调用 list_host_checks"), false
	}
	if len(ids) == 0 {
		ids = asset.HostCheckIDsForGroup("all")
	}
	info, ierr := s.assets.InspectHost(ctx, *a, ids)
	if ierr != nil {
		return errJSON("主机检查失败：" + ierr.Error()), false
	}
	return jsonText(info), false
}
