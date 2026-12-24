package api

import (
	"io"
	"net/http"
	"strconv"
	"strings"

	"data-security-assessor/internal/asset"
	"data-security-assessor/internal/model"
)

func isMaskedSecretInput(v string) bool {
	s := strings.TrimSpace(v)
	if s == "" || s == "__KEEP__" {
		return true
	}
	if strings.HasPrefix(s, "••") || s == "[已脱敏]" {
		return true
	}
	return false
}

func normalizeAssetOSInput(v string) (string, bool) {
	os := strings.ToLower(strings.TrimSpace(v))
	if os == "" {
		return "linux", true
	}
	switch os {
	case "linux", "windows":
		return os, true
	default:
		return "", false
	}
}

func normalizeAssetAuthType(v string) (string, bool) {
	t := strings.ToLower(strings.TrimSpace(v))
	switch t {
	case "", "password", "key":
		return t, true
	default:
		return "", false
	}
}

func normalizeAssetTypeInput(v string) string {
	return strings.ToLower(strings.TrimSpace(v))
}

func defaultPortForAsset(osName, assetType, dbType string) int {
	if assetType == "database" {
		if p := asset.DefaultDBPort(dbType); p > 0 {
			return p
		}
	}
	if osName == "windows" {
		return 3389
	}
	return 22
}

func normalizeAssetDBType(assetType, raw string) (string, bool) {
	if assetType != "database" {
		return "", true
	}
	if strings.TrimSpace(raw) == "" {
		return "mysql", true
	}
	return asset.NormalizeDBType(raw)
}

func cleanTags(tags []string) []string {
	out := make([]string, 0, len(tags))
	seen := map[string]bool{}
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

func (s *Server) ledgerItemForAsset(a model.Asset) model.AssetLedgerItem {
	if s.asset != nil {
		if items, err := s.asset.ListLedger(a.ProjectID); err == nil {
			for _, it := range items {
				if it.ID == a.ID {
					return it
				}
			}
		}
	}
	base := model.MaskAsset(a)
	total := 0
	if s.asset != nil {
		total = len(s.asset.CatalogForAsset(a))
	}
	return model.AssetLedgerItem{Asset: base, AssessmentStatus: "未测评", Total: total}
}

func (s *Server) resetAgentSessions() {
	if s.agent != nil {
		s.agent.ResetSessions()
	}
}

func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	projectID := strings.TrimSpace(q.Get("project_id"))
	status := strings.TrimSpace(q.Get("status"))
	keyword := strings.ToLower(strings.TrimSpace(q.Get("keyword")))
	osFilter := strings.ToLower(strings.TrimSpace(q.Get("os")))
	typeFilter := strings.ToLower(strings.TrimSpace(q.Get("asset_type")))
	envFilter := strings.ToLower(strings.TrimSpace(q.Get("environment")))
	sc := s.scope(r)
	if projectID != "" && !s.projectAccessible(projectID, sc) {
		writeJSON(w, http.StatusOK, map[string]any{"assets": []model.AssetLedgerItem{}, "total": 0})
		return
	}
	items, err := s.asset.ListLedger(projectID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]model.AssetLedgerItem, 0, len(items))
	for _, it := range items {
		if !s.projectAccessible(it.ProjectID, sc) {
			continue
		}
		if status != "" && it.AssessmentStatus != status {
			continue
		}
		if osFilter != "" && strings.ToLower(it.OS) != osFilter {
			continue
		}
		if typeFilter != "" && strings.ToLower(it.AssetType) != typeFilter {
			continue
		}
		if envFilter != "" && strings.ToLower(it.Environment) != envFilter {
			continue
		}
		if keyword != "" {
			hay := strings.ToLower(strings.Join([]string{
				it.Name, it.Host, it.OS, it.AssetType, it.DBType, it.Description, it.Owner, it.Department, it.ProjectName, strings.Join(it.Tags, " "),
			}, " "))
			if !strings.Contains(hay, keyword) {
				continue
			}
		}
		out = append(out, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{"assets": out, "total": len(out)})
}

type assetInput struct {
	ProjectID   string   `json:"project_id"`
	Name        string   `json:"name"`
	Host        string   `json:"host"`
	Port        int      `json:"port"`
	OS          string   `json:"os"`
	AssetType   string   `json:"asset_type"`
	DBType      string   `json:"db_type"`
	Environment string   `json:"environment"`
	Owner       string   `json:"owner"`
	Department  string   `json:"department"`
	Criticality string   `json:"criticality"`
	Tags        []string `json:"tags"`
	Username    string   `json:"username"`
	AuthType    string   `json:"auth_type"`
	Password    string   `json:"password"`
	PrivateKey  string   `json:"private_key"`
	Passphrase  string   `json:"passphrase"`
	Enabled     *bool    `json:"enabled"`
	Description string   `json:"description"`
}

func (s *Server) handleCreateAsset(w http.ResponseWriter, r *http.Request) {
	var in assetInput
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	projectID := strings.TrimSpace(in.ProjectID)
	if projectID == "" {
		writeError(w, http.StatusBadRequest, "project_id 不能为空")
		return
	}
	project, err := s.store.GetProject(projectID)
	if err != nil || !s.projectVisible(project, s.scope(r)) {
		writeError(w, http.StatusBadRequest, "所选项目不存在或无权访问")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "资产名称不能为空")
		return
	}
	host := strings.TrimSpace(in.Host)
	if host == "" {
		writeError(w, http.StatusBadRequest, "主机地址不能为空")
		return
	}
	osName, ok := normalizeAssetOSInput(in.OS)
	if !ok {
		writeError(w, http.StatusBadRequest, "操作系统仅支持 linux 或 windows")
		return
	}
	assetType := normalizeAssetTypeInput(in.AssetType)
	if assetType == "" {
		assetType = "server"
	}
	dbType, ok := normalizeAssetDBType(assetType, in.DBType)
	if !ok {
		writeError(w, http.StatusBadRequest, "数据库类型仅支持 mysql、postgresql、redis 或 mongodb")
		return
	}
	port := in.Port
	if port == 0 {
		port = defaultPortForAsset(osName, assetType, dbType)
	}
	if port < 1 || port > 65535 {
		writeError(w, http.StatusBadRequest, "端口无效（范围 1-65535）")
		return
	}
	authType, ok := normalizeAssetAuthType(in.AuthType)
	if !ok {
		writeError(w, http.StatusBadRequest, "认证方式仅支持 password 或 key")
		return
	}
	if authType == "" {
		if strings.TrimSpace(in.PrivateKey) != "" {
			authType = "key"
		} else if in.Password != "" {
			authType = "password"
		}
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	a := &model.Asset{
		ProjectID:   project.ID,
		ProjectName: project.Name,
		Name:        name,
		Host:        host,
		Port:        port,
		OS:          osName,
		AssetType:   assetType,
		DBType:      dbType,
		Environment: strings.TrimSpace(in.Environment),
		Owner:       strings.TrimSpace(in.Owner),
		Department:  strings.TrimSpace(in.Department),
		Criticality: strings.TrimSpace(in.Criticality),
		Tags:        cleanTags(in.Tags),
		Username:    strings.TrimSpace(in.Username),
		AuthType:    authType,
		Password:    in.Password,
		PrivateKey:  in.PrivateKey,
		Passphrase:  in.Passphrase,
		Enabled:     enabled,
		Description: strings.TrimSpace(in.Description),
	}
	if err := s.store.SaveAsset(a); err != nil {
		writeError(w, http.StatusInternalServerError, "保存资产失败: "+err.Error())
		return
	}
	s.resetAgentSessions()
	masked := model.MaskAsset(*a)
	item := s.ledgerItemForAsset(*a)
	writeJSON(w, http.StatusOK, map[string]any{"asset": masked, "ledger": item, "item": item})
}

func (s *Server) handleGetAsset(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.GetAsset(r.PathValue("id"))
	if err != nil || !s.assetVisible(a, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到资产")
		return
	}
	item := s.ledgerItemForAsset(*a)
	resp := map[string]any{"asset": model.MaskAsset(*a), "ledger": item, "item": item}
	if runs, rerr := s.asset.ListRuns("", a.ID, 1); rerr == nil && len(runs) > 0 {
		resp["latest_run"] = runs[0]
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateAsset(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.GetAsset(r.PathValue("id"))
	if err != nil || !s.assetVisible(a, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到资产")
		return
	}
	var in struct {
		ProjectID   *string   `json:"project_id"`
		Name        *string   `json:"name"`
		Host        *string   `json:"host"`
		Port        *int      `json:"port"`
		OS          *string   `json:"os"`
		AssetType   *string   `json:"asset_type"`
		DBType      *string   `json:"db_type"`
		Environment *string   `json:"environment"`
		Owner       *string   `json:"owner"`
		Department  *string   `json:"department"`
		Criticality *string   `json:"criticality"`
		Tags        *[]string `json:"tags"`
		Username    *string   `json:"username"`
		AuthType    *string   `json:"auth_type"`
		Password    *string   `json:"password"`
		PrivateKey  *string   `json:"private_key"`
		Passphrase  *string   `json:"passphrase"`
		Enabled     *bool     `json:"enabled"`
		Description *string   `json:"description"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	if in.ProjectID != nil {
		pid := strings.TrimSpace(*in.ProjectID)
		if pid != "" && pid != a.ProjectID {
			project, perr := s.store.GetProject(pid)
			if perr != nil || !s.projectVisible(project, s.scope(r)) {
				writeError(w, http.StatusBadRequest, "所选项目不存在或无权访问")
				return
			}
			a.ProjectID = project.ID
			a.ProjectName = project.Name
		}
	}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" {
			writeError(w, http.StatusBadRequest, "资产名称不能为空")
			return
		}
		a.Name = name
	}
	if in.Host != nil {
		host := strings.TrimSpace(*in.Host)
		if host == "" {
			writeError(w, http.StatusBadRequest, "主机地址不能为空")
			return
		}
		a.Host = host
	}
	if in.Port != nil {
		port := *in.Port
		if port < 0 || port > 65535 {
			writeError(w, http.StatusBadRequest, "端口无效（范围 1-65535）")
			return
		}
		a.Port = port
	}
	if in.OS != nil {
		osName, ok := normalizeAssetOSInput(*in.OS)
		if !ok {
			writeError(w, http.StatusBadRequest, "操作系统仅支持 linux 或 windows")
			return
		}
		a.OS = osName
	}
	if in.AssetType != nil {
		a.AssetType = normalizeAssetTypeInput(*in.AssetType)
	}
	if in.DBType != nil {
		a.DBType = strings.TrimSpace(*in.DBType)
	}
	if in.AssetType != nil || in.DBType != nil {
		dbType, ok := normalizeAssetDBType(a.AssetType, a.DBType)
		if !ok {
			writeError(w, http.StatusBadRequest, "数据库类型仅支持 mysql、postgresql、redis 或 mongodb")
			return
		}
		a.DBType = dbType
	}
	if in.Environment != nil {
		a.Environment = strings.TrimSpace(*in.Environment)
	}
	if in.Owner != nil {
		a.Owner = strings.TrimSpace(*in.Owner)
	}
	if in.Department != nil {
		a.Department = strings.TrimSpace(*in.Department)
	}
	if in.Criticality != nil {
		a.Criticality = strings.TrimSpace(*in.Criticality)
	}
	if in.Tags != nil {
		a.Tags = cleanTags(*in.Tags)
	}
	if in.Username != nil {
		a.Username = strings.TrimSpace(*in.Username)
	}
	if in.Description != nil {
		a.Description = strings.TrimSpace(*in.Description)
	}
	if in.Enabled != nil {
		a.Enabled = *in.Enabled
	}
	if a.AssetType == "database" && strings.TrimSpace(a.DBType) == "" {
		a.DBType = "mysql"
	}
	if a.AssetType != "database" {
		a.DBType = ""
	}
	if a.Port == 0 {
		a.Port = defaultPortForAsset(a.OS, a.AssetType, a.DBType)
	}
	// Credentials: blank or masked values preserve the existing secret.
	if in.Password != nil && !isMaskedSecretInput(*in.Password) {
		a.Password = *in.Password
	}
	if in.PrivateKey != nil && !isMaskedSecretInput(*in.PrivateKey) {
		a.PrivateKey = *in.PrivateKey
	}
	if in.Passphrase != nil && !isMaskedSecretInput(*in.Passphrase) {
		a.Passphrase = *in.Passphrase
	}
	if in.AuthType != nil {
		authType, ok := normalizeAssetAuthType(*in.AuthType)
		if !ok {
			writeError(w, http.StatusBadRequest, "认证方式仅支持 password 或 key")
			return
		}
		if authType != "" {
			a.AuthType = authType
		}
	}
	if a.AuthType == "" {
		if strings.TrimSpace(a.PrivateKey) != "" {
			a.AuthType = "key"
		} else if a.Password != "" {
			a.AuthType = "password"
		}
	}
	if a.Port == 0 {
		a.Port = 22
	}
	if a.OS == "" {
		a.OS = "linux"
	}
	if err := s.store.SaveAsset(a); err != nil {
		writeError(w, http.StatusInternalServerError, "保存资产失败: "+err.Error())
		return
	}
	s.resetAgentSessions()
	item := s.ledgerItemForAsset(*a)
	writeJSON(w, http.StatusOK, map[string]any{"asset": model.MaskAsset(*a), "ledger": item, "item": item})
}

func (s *Server) handleDeleteAsset(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if a, err := s.store.GetAsset(id); err != nil || !s.assetVisible(a, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到资产")
		return
	}
	if err := s.store.DeleteAsset(id); err != nil {
		writeError(w, http.StatusInternalServerError, "删除资产失败: "+err.Error())
		return
	}
	s.resetAgentSessions()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestAsset(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.GetAsset(r.PathValue("id"))
	if err != nil || !s.assetVisible(a, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到资产")
		return
	}
	msg, latency, terr := s.asset.TestConnection(*a)
	resp := map[string]any{
		"ok":         terr == nil,
		"message":    msg,
		"latency_ms": latency.Milliseconds(),
	}
	if terr != nil {
		resp["message"] = terr.Error()
		resp["error"] = terr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleWindowsCollectorScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="windows-check-collector.ps1"`)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, asset.WindowsCollectorScript())
}

func (s *Server) handleImportWindowsCollectorResult(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.GetAsset(r.PathValue("id"))
	if err != nil || !s.assetVisible(a, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到资产")
		return
	}
	if asset.IsDatabaseAsset(*a) || strings.ToLower(strings.TrimSpace(a.OS)) != "windows" {
		writeError(w, http.StatusBadRequest, "仅 Windows 服务器资产支持本地采集导入")
		return
	}
	var in asset.WindowsCollectorResult
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "采集结果文件格式错误")
		return
	}
	run, err := s.asset.RunWindowsCollector(*a, in, "local_collector")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	item := s.ledgerItemForAsset(*a)
	writeJSON(w, http.StatusOK, map[string]any{"run": run, "ledger": item, "item": item})
}

func (s *Server) handleCheckCatalog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	checks := asset.CatalogForAssetType(q.Get("asset_type"), q.Get("os"), q.Get("db_type"))
	writeJSON(w, http.StatusOK, map[string]any{"checks": checks, "total": len(checks)})
}

func (s *Server) handleAssessAssets(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ProjectID     string   `json:"project_id"`
		AssetIDs      []string `json:"asset_ids"`
		CheckIDs      []string `json:"check_ids"`
		MaskSensitive *bool    `json:"mask_sensitive"`
		Trigger       string   `json:"trigger"`
	}
	if err := readJSONBody(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	projectID := strings.TrimSpace(in.ProjectID)
	if projectID == "" {
		writeError(w, http.StatusBadRequest, "project_id 不能为空")
		return
	}
	if p, err := s.store.GetProject(projectID); err != nil || !s.projectVisible(p, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到项目")
		return
	}
	trigger := strings.TrimSpace(in.Trigger)
	if trigger == "" {
		trigger = "manual"
	}
	jobID, err := s.asset.StartProjectAssessment(projectID, in.AssetIDs, in.CheckIDs, in.MaskSensitive, trigger)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	mask := true
	if cfg, cerr := s.store.GetConfig(); cerr == nil {
		mask = model.SensitiveSanitizeEnabled(cfg)
	}
	if in.MaskSensitive != nil {
		mask = *in.MaskSensitive
	}
	prog := s.asset.ActiveStatus(projectID)
	totalAssets := prog.TotalAssets
	if totalAssets == 0 {
		if items, lerr := s.asset.ListLedger(projectID); lerr == nil {
			totalAssets = len(items)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job_id":         jobID,
		"running":        true,
		"total_assets":   totalAssets,
		"mask_sensitive": mask,
		"project_id":     projectID,
	})
}

func (s *Server) handleAssessStatus(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))
	if projectID == "" {
		writeError(w, http.StatusBadRequest, "缺少 project_id")
		return
	}
	if p, err := s.store.GetProject(projectID); err != nil || !s.projectVisible(p, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到项目")
		return
	}
	prog := s.asset.ActiveStatus(projectID)
	byStatus := map[string]int{}
	assetCount := 0
	if items, err := s.asset.ListLedger(projectID); err == nil {
		assetCount = len(items)
		for _, it := range items {
			byStatus[it.AssessmentStatus]++
		}
	}
	type statusResponse struct {
		model.AssessmentProgress
		AssetCount     int            `json:"asset_count"`
		AssetsByStatus map[string]int `json:"assets_by_status,omitempty"`
	}
	writeJSON(w, http.StatusOK, statusResponse{AssessmentProgress: prog, AssetCount: assetCount, AssetsByStatus: byStatus})
}

func (s *Server) handleListAssetRuns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	projectID := strings.TrimSpace(q.Get("project_id"))
	assetID := strings.TrimSpace(q.Get("asset_id"))
	limit := 20
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	sc := s.scope(r)
	if projectID != "" && !s.projectAccessible(projectID, sc) {
		writeJSON(w, http.StatusOK, map[string]any{"runs": []model.AssetCheckRun{}, "total": 0})
		return
	}
	if assetID != "" {
		if a, aerr := s.store.GetAsset(assetID); aerr != nil || !s.assetVisible(a, sc) {
			writeJSON(w, http.StatusOK, map[string]any{"runs": []model.AssetCheckRun{}, "total": 0})
			return
		}
	}
	runs, err := s.asset.ListRuns(projectID, assetID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]model.AssetCheckRun, 0, len(runs))
	for i := range runs {
		if s.runVisible(&runs[i], sc) {
			out = append(out, runs[i])
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": out, "total": len(out)})
}

func (s *Server) handleGetAssetRun(w http.ResponseWriter, r *http.Request) {
	run, err := s.asset.GetRun(r.PathValue("id"))
	if err != nil || !s.runVisible(run, s.scope(r)) {
		writeError(w, http.StatusNotFound, "未找到远程核查记录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": run})
}
