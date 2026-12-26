// Package mcpdatabase implements a built-in stdio MCP server exposing granular
// read-only database inspection tools. It runs inside the application container
// (same binary with -mcp=database) and is consumed by the local MCP client.
package mcpdatabase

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

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

var assetIDProperty = map[string]any{
	"type":        "string",
	"description": "数据库资产 ID（来自 list_database_assets 或 list_assets）",
}

func toolDefs() []toolDef {
	obj := func(props map[string]any, required ...string) map[string]any {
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
	return []toolDef{
		{
			Name:        "list_database_assets",
			Description: "列出已登记的数据库资产（仅返回资产 ID、名称、数据库类型、端口、所属项目和测评状态，不返回主机地址、用户名或密码）。可选择按项目过滤。",
			InputSchema: obj(map[string]any{
				"project_id": map[string]any{"type": "string", "description": "可选，项目 ID"},
			}),
		},
		{
			Name:        "list_database_checks",
			Description: "列出指定数据库类型支持的内置只读检查项与分组（accounts/privileges/network/encryption/audit/all）。支持 mysql、postgresql、redis、mongodb。",
			InputSchema: obj(map[string]any{
				"db_type": map[string]any{"type": "string", "description": "数据库类型：mysql、postgresql、redis、mongodb"},
			}, "db_type"),
		},
		{
			Name:        "test_database_connection",
			Description: "使用服务端保存的数据库凭据测试指定数据库资产连接，返回连接结果、延迟和版本，不返回凭据。",
			InputSchema: obj(map[string]any{"asset_id": assetIDProperty}, "asset_id"),
		},
		{
			Name:        "get_database_info",
			Description: "获取数据库资产只读概览：数据库版本、数据库列表、关键安全配置（脱敏、不含密码）和读取错误。",
			InputSchema: obj(map[string]any{"asset_id": assetIDProperty}, "asset_id"),
		},
		{
			Name:        "check_database_accounts",
			Description: "检查数据库账号与身份鉴别配置：空口令账号、远程 root/管理员账号、认证方式与口令策略。",
			InputSchema: obj(map[string]any{"asset_id": assetIDProperty}, "asset_id"),
		},
		{
			Name:        "check_database_privileges",
			Description: "检查数据库访问控制与高权限配置：账号权限、文件导入导出权限、角色/超级用户、高权限用户等。",
			InputSchema: obj(map[string]any{"asset_id": assetIDProperty}, "asset_id"),
		},
		{
			Name:        "check_database_network",
			Description: "检查数据库监听地址、绑定地址、保护模式及网络暴露情况。",
			InputSchema: obj(map[string]any{"asset_id": assetIDProperty}, "asset_id"),
		},
		{
			Name:        "check_database_encryption",
			Description: "检查数据库传输加密配置（MySQL TLS、PostgreSQL SSL、Redis TLS、MongoDB TLS）。",
			InputSchema: obj(map[string]any{"asset_id": assetIDProperty}, "asset_id"),
		},
		{
			Name:        "check_database_audit",
			Description: "检查数据库审计/日志配置（MySQL 日志与审计、PostgreSQL 日志、MongoDB auditLog；Redis 检查持久化相关配置）。",
			InputSchema: obj(map[string]any{"asset_id": assetIDProperty}, "asset_id"),
		},
		{
			Name:        "check_database_security",
			Description: "按指定分组或检查项执行数据库安全核查（只读，不保存核查记录）。若需保存核查记录和证据，完成检查后请调用内置 run_asset_assessment。",
			InputSchema: obj(map[string]any{
				"asset_id": assetIDProperty,
				"groups": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "可选，分组：accounts、privileges、network、encryption、audit；不传则执行全部检查",
				},
				"check_ids": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "可选，指定检查项 ID（来自 list_database_checks）",
				},
			}, "asset_id"),
		},
	}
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
			"serverInfo":      map[string]any{"name": "hengjian-database-tools", "version": "1.0.0"},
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

func (s *Server) callTool(ctx context.Context, name string, raw json.RawMessage) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	switch name {
	case "list_database_assets":
		return s.listDatabaseAssets(raw)
	case "list_database_checks":
		return s.listDatabaseChecks(raw)
	case "test_database_connection":
		return s.testConnection(ctx, raw)
	case "get_database_info":
		return s.getDatabaseInfo(ctx, raw)
	case "check_database_accounts":
		return s.runGroup(ctx, raw, "accounts")
	case "check_database_privileges":
		return s.runGroup(ctx, raw, "privileges")
	case "check_database_network":
		return s.runGroup(ctx, raw, "network")
	case "check_database_encryption":
		return s.runGroup(ctx, raw, "encryption")
	case "check_database_audit":
		return s.runGroup(ctx, raw, "audit")
	case "check_database_security":
		return s.checkDatabaseSecurity(ctx, raw)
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

func (s *Server) dbAsset(id string, raw json.RawMessage) (*model.Asset, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("asset_id 不能为空")
	}
	a, err := s.st.GetAsset(id)
	if err != nil || !access.CanAccessAsset(s.st, access.Extract(raw), a) {
		return nil, fmt.Errorf("未找到资产：%s", id)
	}
	if !asset.IsDatabaseAsset(*a) {
		return nil, fmt.Errorf("资产 %s 不是数据库类型（当前类型：%s）", id, a.AssetType)
	}
	return a, nil
}

func (s *Server) listDatabaseAssets(raw json.RawMessage) (string, bool) {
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
		if !access.CanAccessProject(s.st, caller, it.ProjectID) || !asset.IsDatabaseAsset(it.Asset) {
			continue
		}
		out = append(out, map[string]any{
			"asset_id":          it.ID,
			"name":              it.Name,
			"db_type":           it.DBType,
			"port":              it.Port,
			"project_id":        it.ProjectID,
			"project_name":      it.ProjectName,
			"assessment_status": it.AssessmentStatus,
			"last_error":        it.LastError,
			"enabled":           it.Enabled,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return fmt.Sprint(out[i]["name"]) < fmt.Sprint(out[j]["name"])
	})
	return jsonText(map[string]any{"total": len(out), "assets": out}), false
}

func (s *Server) listDatabaseChecks(raw json.RawMessage) (string, bool) {
	var in struct {
		DBType string `json:"db_type"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	dbType, ok := asset.NormalizeDBType(in.DBType)
	if !ok {
		return errJSON("不支持的数据库类型：" + in.DBType), true
	}
	checks := asset.CatalogForAssetType("database", "linux", dbType)
	groups := map[string][]string{}
	for _, g := range []string{"accounts", "privileges", "network", "encryption", "audit", "all"} {
		groups[g] = asset.DatabaseCheckIDsForGroup(dbType, g)
	}
	return jsonText(map[string]any{"db_type": dbType, "total": len(checks), "checks": checks, "groups": groups}), false
}

func (s *Server) testConnection(ctx context.Context, raw json.RawMessage) (string, bool) {
	var in struct {
		AssetID string `json:"asset_id"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	a, err := s.dbAsset(in.AssetID, raw)
	if err != nil {
		return errJSON(err.Error()), true
	}
	msg, latency, terr := s.assets.TestConnection(*a)
	out := map[string]any{
		"asset_id":   a.ID,
		"asset_name": a.Name,
		"db_type":    a.DBType,
		"ok":         terr == nil,
		"message":    msg,
		"latency_ms": latency.Milliseconds(),
	}
	if terr != nil {
		out["error"] = terr.Error()
		out["message"] = terr.Error()
	}
	return jsonText(out), false
}

func (s *Server) getDatabaseInfo(ctx context.Context, raw json.RawMessage) (string, bool) {
	var in struct {
		AssetID string `json:"asset_id"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	a, err := s.dbAsset(in.AssetID, raw)
	if err != nil {
		return errJSON(err.Error()), true
	}
	info, err := s.assets.DatabaseOverview(ctx, *a)
	if err != nil {
		return errJSON("数据库连接失败：" + err.Error()), false
	}
	return jsonText(info), false
}

func (s *Server) runGroup(ctx context.Context, raw json.RawMessage, group string) (string, bool) {
	var in struct {
		AssetID string `json:"asset_id"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	a, err := s.dbAsset(in.AssetID, raw)
	if err != nil {
		return errJSON(err.Error()), true
	}
	ids := asset.DatabaseCheckIDsForGroup(a.DBType, group)
	if len(ids) == 0 {
		return jsonText(map[string]any{
			"asset_id": a.ID, "asset_name": a.Name, "db_type": a.DBType, "group": group,
			"checks": []any{}, "message": "该数据库类型暂无对应分组检查项",
		}), false
	}
	info, err := s.assets.InspectDatabase(ctx, *a, ids)
	if err != nil {
		return errJSON("数据库连接失败：" + err.Error()), false
	}
	return jsonText(map[string]any{
		"asset_id":   info.AssetID,
		"asset_name": info.AssetName,
		"db_type":    info.DBType,
		"version":    info.Version,
		"group":      group,
		"checks":     info.Checks,
		"errors":     info.Errors,
	}), false
}

func (s *Server) checkDatabaseSecurity(ctx context.Context, raw json.RawMessage) (string, bool) {
	var in struct {
		AssetID  string   `json:"asset_id"`
		Groups   []string `json:"groups"`
		CheckIDs []string `json:"check_ids"`
	}
	if err := decodeArgs(raw, &in); err != nil {
		return errJSON("参数解析失败：" + err.Error()), true
	}
	a, err := s.dbAsset(in.AssetID, raw)
	if err != nil {
		return errJSON(err.Error()), true
	}
	ids := make([]string, 0)
	if len(in.CheckIDs) > 0 {
		ids = append(ids, in.CheckIDs...)
	} else if len(in.Groups) > 0 {
		seen := map[string]bool{}
		for _, g := range in.Groups {
			for _, id := range asset.DatabaseCheckIDsForGroup(a.DBType, g) {
				if !seen[id] {
					seen[id] = true
					ids = append(ids, id)
				}
			}
		}
	}
	if len(ids) == 0 && (len(in.Groups) > 0 || len(in.CheckIDs) > 0) {
		return errJSON("未找到匹配的检查分组或检查项，请先调用 list_database_checks 查看可用分组和检查项"), false
	}
	if len(ids) == 0 {
		info, ierr := s.assets.InspectDatabase(ctx, *a, nil)
		if ierr != nil {
			return errJSON("数据库连接失败：" + ierr.Error()), false
		}
		return jsonText(info), false
	}
	info, ierr := s.assets.InspectDatabase(ctx, *a, ids)
	if ierr != nil {
		return errJSON("数据库连接失败：" + ierr.Error()), false
	}
	return jsonText(info), false
}
