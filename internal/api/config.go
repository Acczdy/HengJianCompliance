package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/norma/memory"

	"data-security-assessor/internal/auth"
	"data-security-assessor/internal/llmprov"
	"data-security-assessor/internal/mcpmanager"
	"data-security-assessor/internal/model"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{
		"status":         "ok",
		"time":           time.Now().Format(time.RFC3339),
		"uptime_seconds": int(time.Since(s.start).Seconds()),
		"version":        "1.2.3",
		"name":           "衡鉴合规测评智能体",
		"brand":          "衡鉴合规测评",
	}
	if canSeeModelInfo(r) && s.llm != nil {
		if pc, err := s.llm.Active(); err == nil {
			out["provider"] = pc.Name
			out["model"] = pc.Model
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func canSeeModelInfo(r *http.Request) bool {
	sess, ok := authSessionFromContext(r.Context())
	if !ok {
		return false
	}
	if sess.Role == auth.RoleAdmin {
		return true
	}
	for _, perm := range []string{auth.PermChat, auth.PermAssess, auth.PermModelConfig, auth.PermSensitive} {
		if auth.HasPermission(sess.Role, sess.Permissions, perm) {
			return true
		}
	}
	return false
}

// handleRuntimeConfig exposes the minimal, non-sensitive model display fields
// needed by chat and assessment pages. Full provider configuration (gateway
// URLs, tuning parameters, keys, masking rules) stays behind model_config.
func (s *Server) handleRuntimeConfig(w http.ResponseWriter, r *http.Request) {
	providers := make([]map[string]any, 0)
	activeID := ""
	sensitiveEnabled := true
	if s.llm != nil {
		cfg := s.llm.Config()
		activeID = cfg.ActiveProviderID
		sensitiveEnabled = model.SensitiveSanitizeEnabled(cfg)
		for _, p := range cfg.Providers {
			providers = append(providers, map[string]any{
				"id": p.ID, "name": p.Name, "model": p.Model, "protocol": p.Protocol,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active_provider_id": activeID,
		"providers":          providers,
		"sensitive_sanitize": sensitiveEnabled,
	})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(r)
	projects := s.accessibleProjects(sc)
	standards, _ := s.store.ListStandards()
	allEvidence, _ := s.store.ListEvidence()
	evidence := make([]model.EvidenceMeta, 0, len(allEvidence))
	for i := range allEvidence {
		if s.evidenceVisible(&allEvidence[i], sc) {
			evidence = append(evidence, allEvidence[i])
		}
	}
	allRecords, _ := s.store.ListRecords()
	records := make([]model.AssessmentRecord, 0, len(allRecords))
	for i := range allRecords {
		if s.recordVisible(&allRecords[i], sc) {
			records = append(records, allRecords[i])
		}
	}
	allReports, _ := s.store.ListReports()
	reports := make([]model.Report, 0, len(allReports))
	for i := range allReports {
		if s.reportVisible(&allReports[i], sc) {
			reports = append(reports, allReports[i])
		}
	}
	allSessions, _ := s.store.ListSessions()
	sessions := make([]model.SessionMeta, 0, len(allSessions))
	for i := range allSessions {
		if s.sessionVisible(&allSessions[i], sc) {
			sessions = append(sessions, allSessions[i])
		}
	}
	allAssets, _ := s.store.ListAssets()
	assets := make([]model.Asset, 0, len(allAssets))
	for i := range allAssets {
		if s.assetVisible(&allAssets[i], sc) {
			assets = append(assets, allAssets[i])
		}
	}
	allAssetRuns, _ := s.store.ListAssetRuns()
	assetRuns := make([]model.AssetCheckRun, 0, len(allAssetRuns))
	for i := range allAssetRuns {
		if s.runVisible(&allAssetRuns[i], sc) {
			assetRuns = append(assetRuns, allAssetRuns[i])
		}
	}
	indicators, chunks := 0, 0
	for _, st := range standards {
		indicators += st.IndicatorCount
	}
	for _, e := range evidence {
		chunks += e.ChunkCount
	}
	byConclusion := map[string]int{"符合": 0, "部分符合": 0, "不符合": 0, "不适用": 0}
	for _, r := range records {
		byConclusion[r.Conclusion]++
	}
	mcpStatus := s.mcp.Status()
	running := 0
	for _, m := range mcpStatus {
		if m.Running {
			running++
		}
	}
	writeJSON(w, http.StatusOK, model.Stats{
		Projects: len(projects),
		Assets:   len(assets), AssetCheckRuns: len(assetRuns),
		Standards: len(standards), Indicators: indicators,
		EvidenceDocs: len(evidence), EvidenceChunks: chunks,
		Records: len(records), RecordsByConclusion: byConclusion,
		Reports:  len(reports),
		Sessions: len(sessions), Skills: len(s.skills.List()),
		MCPServers: len(mcpStatus), MCPRunning: running,
	})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, llmprov.MaskConfig(s.currentConfig()))
}

func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var in model.AppConfig
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误: "+err.Error())
		return
	}
	merged := llmprov.MergeSecrets(in, s.currentConfig())
	var err error
	if s.llm != nil {
		err = s.llm.SaveConfig(merged)
	} else if s.store != nil {
		err = s.store.SaveConfig(merged)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存配置失败: "+err.Error())
		return
	}
	if s.agent != nil {
		s.resetAgentSessions()
	}
	writeJSON(w, http.StatusOK, llmprov.MaskConfig(s.currentConfig()))
}

func (s *Server) handleSetActiveProvider(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ProviderID string `json:"provider_id"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	cfg := s.llm.Config()
	found := false
	for _, p := range cfg.Providers {
		if p.ID == in.ProviderID {
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusBadRequest, "未找到模型配置")
		return
	}
	cfg.ActiveProviderID = in.ProviderID
	if err := s.llm.SaveConfig(cfg); err != nil {
		writeError(w, http.StatusInternalServerError, "保存失败: "+err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, llmprov.MaskConfig(s.llm.Config()))
}

func (s *Server) handleTestProvider(w http.ResponseWriter, r *http.Request) {
	var pc model.ProviderConfig
	if err := readJSONBody(r, &pc); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if pc.ID != "" {
		if existing, err := s.llm.Provider(pc.ID); err == nil {
			key := strings.TrimSpace(pc.APIKey)
			if key == "" || strings.HasPrefix(key, "••") || key == "__KEEP__" {
				pc.APIKey = existing.APIKey
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	reply, latency, err := s.llm.Test(ctx, pc)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "latency_ms": latency.Milliseconds()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reply": reply, "latency_ms": latency.Milliseconds()})
}

// ---------- Skills ----------

func (s *Server) handleListSkills(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"skills": s.skills.List()})
}

func (s *Server) handleAddSkill(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name         string `json:"name"`
		Description  string `json:"description"`
		Instructions string `json:"instructions"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	info, err := s.skills.Add(in.Name, in.Description, in.Instructions)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"skill": info, "skills": s.skills.List()})
}

func (s *Server) handleUpdateSkill(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	var in struct {
		Name         string `json:"name"`
		Description  string `json:"description"`
		Instructions string `json:"instructions"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if name == "" {
		name = strings.TrimSpace(in.Name)
	}
	if name == "" {
		writeError(w, http.StatusBadRequest, "缺少技能名称")
		return
	}
	info, err := s.skills.Update(name, in.Description, in.Instructions)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"skill": info, "skills": s.skills.List()})
}

func (s *Server) handleDeleteSkill(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		writeError(w, http.StatusBadRequest, "缺少 name 参数")
		return
	}
	if err := s.skills.Delete(name); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "skills": s.skills.List()})
}

func (s *Server) handleReloadSkills(w http.ResponseWriter, r *http.Request) {
	if err := s.skills.Reload(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "skills": s.skills.List()})
}

// ---------- MCP ----------

func (s *Server) handleListMCP(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"servers": s.mcp.Status()})
}

func (s *Server) handleSaveMCP(w http.ResponseWriter, r *http.Request) {
	var cfg model.MCPServerConfig
	if err := readJSONBody(r, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if id := r.PathValue("id"); id != "" {
		cfg.ID = id
	}
	if cfg.ID == mcpmanager.BuiltinDatabaseServerID {
		cfg.Builtin = true
	}
	cfg.Name = strings.TrimSpace(cfg.Name)
	cfg.Command = strings.TrimSpace(cfg.Command)
	if cfg.Name == "" {
		writeError(w, http.StatusBadRequest, "MCP 服务名称不能为空")
		return
	}
	if cfg.Command == "" {
		writeError(w, http.StatusBadRequest, "启动命令不能为空")
		return
	}
	if cfg.Env == nil {
		cfg.Env = map[string]string{}
	}
	if err := s.store.SaveMCP(&cfg); err != nil {
		writeError(w, http.StatusInternalServerError, "保存失败: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	_ = s.mcp.Reload(ctx)
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"servers": s.mcp.Status()})
}

func (s *Server) handleDeleteMCP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == mcpmanager.BuiltinDatabaseServerID || id == mcpmanager.BuiltinSystemServerID || id == mcpmanager.BuiltinHostServerID {
		writeError(w, http.StatusBadRequest, "内置 MCP 服务不可删除，可停用或编辑")
		return
	}
	if err := s.store.DeleteMCP(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	_ = s.mcp.Reload(ctx)
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"servers": s.mcp.Status()})
}

func (s *Server) handleTestMCP(w http.ResponseWriter, r *http.Request) {
	var cfg model.MCPServerConfig
	if err := readJSONBody(r, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if strings.TrimSpace(cfg.Command) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "启动命令不能为空"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	tools, err := s.mcp.Test(ctx, cfg)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tools": tools})
}

func (s *Server) handleReloadMCP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	if err := s.mcp.Reload(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "servers": s.mcp.Status()})
}

// ---------- Memory ----------

func (s *Server) handleListMemory(w http.ResponseWriter, r *http.Request) {
	store := memory.NewStore(s.store.MemoryDir())
	items, err := store.Scan()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]model.MemoryItem, 0, len(items))
	for _, it := range items {
		out = append(out, model.MemoryItem{Name: it.Name, Description: it.Description, Type: string(it.Type), Content: it.Content, Path: it.Path, ModTime: it.ModTime})
	}
	writeJSON(w, http.StatusOK, map[string]any{"memories": out})
}

func (s *Server) handleDeleteMemory(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		writeError(w, http.StatusBadRequest, "缺少 name 参数")
		return
	}
	store := memory.NewStore(s.store.MemoryDir())
	item, err := store.Read(name)
	if err != nil {
		writeError(w, http.StatusNotFound, "未找到记忆")
		return
	}
	base, _ := filepath.Abs(s.store.MemoryDir())
	target, _ := filepath.Abs(item.Path)
	if target == base || !strings.HasPrefix(target, base+string(os.PathSeparator)) {
		writeError(w, http.StatusBadRequest, "非法路径")
		return
	}
	if err := os.Remove(target); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("删除失败: %v", err))
		return
	}
	_ = os.Remove(filepath.Join(base, "MEMORY.md"))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
