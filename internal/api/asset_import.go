package api

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xuri/excelize/v2"

	"data-security-assessor/internal/model"
)

var importAssetHeaders = []string{
	"资产名称", "主机地址", "端口", "操作系统", "资产类型", "运行环境",
	"负责人", "所属部门", "重要级别", "标签", "登录用户名", "认证方式",
	"密码", "私钥", "私钥口令", "启用", "描述", "数据库类型",
}

var headerAliases = map[string]string{
	"资产名称": "name", "名称": "name", "资产": "name", "name": "name", "asset_name": "name",
	"主机地址": "host", "主机": "host", "ip": "host", "ip地址": "host", "host": "host", "hostname": "host", "address": "host",
	"ssh端口": "port", "端口": "port", "port": "port",
	"操作系统": "os", "系统": "os", "os": "os",
	"资产类型": "asset_type", "类型": "asset_type", "asset_type": "asset_type", "type": "asset_type",
	"运行环境": "environment", "环境": "environment", "environment": "environment", "env": "environment",
	"负责人": "owner", "责任人": "owner", "owner": "owner",
	"所属部门": "department", "部门": "department", "department": "department",
	"重要级别": "criticality", "重要程度": "criticality", "级别": "criticality", "criticality": "criticality",
	"标签": "tags", "tags": "tags", "tag": "tags",
	"登录用户名": "username", "用户名": "username", "username": "username", "user": "username",
	"认证方式": "auth_type", "auth_type": "auth_type", "authtype": "auth_type",
	"密码": "password", "登录密码": "password", "password": "password",
	"私钥": "private_key", "private_key": "private_key", "privatekey": "private_key",
	"私钥口令": "passphrase", "口令": "passphrase", "passphrase": "passphrase",
	"启用": "enabled", "是否启用": "enabled", "enabled": "enabled",
	"描述": "description", "说明": "description", "备注": "description", "description": "description",
	"数据库类型": "db_type", "数据库": "db_type", "db_type": "db_type", "dbtype": "db_type",
	"项目": "project", "所属项目": "project", "项目id": "project", "project_id": "project", "project": "project",
}

func normalizeImportHeader(h string) string {
	h = strings.TrimSpace(strings.TrimPrefix(h, "\ufeff"))
	h = strings.ToLower(strings.ReplaceAll(h, " ", ""))
	if key, ok := headerAliases[h]; ok {
		return key
	}
	return h
}

func parseImportRows(filename string, data []byte) ([][]string, error) {
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".xlsx", ".xlsm":
		f, err := excelize.OpenReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("Excel 文件解析失败: %w", err)
		}
		defer f.Close()
		sheet := f.GetSheetName(0)
		if sheet == "" {
			return nil, errors.New("Excel 文件没有工作表")
		}
		return f.GetRows(sheet)
	case ".csv", ".txt":
		trimmed := bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
		r := csv.NewReader(bytes.NewReader(trimmed))
		r.FieldsPerRecord = -1
		r.LazyQuotes = true
		firstLine := string(trimmed)
		if i := strings.IndexByte(firstLine, '\n'); i >= 0 {
			firstLine = firstLine[:i]
		}
		if strings.Contains(firstLine, "\t") && !strings.Contains(firstLine, ",") {
			r.Comma = '\t'
		}
		rows, err := r.ReadAll()
		if err != nil {
			return nil, fmt.Errorf("CSV 文件解析失败: %w", err)
		}
		return rows, nil
	default:
		return nil, errors.New("仅支持 CSV / Excel（.csv / .xlsx / .xlsm）文件")
	}
}

func mapImportLabel(v string, mapping map[string]string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if m, ok := mapping[strings.ToLower(v)]; ok {
		return m
	}
	if m, ok := mapping[v]; ok {
		return m
	}
	return strings.ToLower(v)
}

var (
	importTypeMap = map[string]string{"server": "server", "服务器": "server", "database": "database", "数据库": "database", "network": "network", "网络设备": "network", "application": "application", "应用系统": "application", "terminal": "terminal", "终端": "terminal", "other": "other", "其他": "other"}
	importEnvMap  = map[string]string{"production": "production", "生产": "production", "生产环境": "production", "staging": "staging", "预发": "staging", "预发环境": "staging", "test": "test", "测试": "test", "测试环境": "test", "office": "office", "办公": "office", "办公环境": "office", "other": "other", "其他": "other"}
	importCritMap = map[string]string{"high": "high", "高": "high", "medium": "medium", "中": "medium", "low": "low", "低": "low"}
	importAuthMap = map[string]string{"password": "password", "密码": "password", "密码认证": "password", "key": "key", "私钥": "key", "私钥认证": "key"}
)

func splitImportTags(s string) []string {
	return cleanTags(strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == '，' || r == ';' || r == '；' || r == '|'
	}))
}

func parseImportEnabled(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	return !(s == "false" || s == "0" || s == "否" || s == "停用" || s == "禁用" || s == "disabled" || s == "no")
}

// handleImportAssets imports assets from CSV/Excel into the ledger. Rows are
// matched to an existing asset by (project, host, port) and updated in place.
func (s *Server) handleImportAssets(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(20 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "上传表单解析失败")
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "请选择要导入的资产文件")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 20<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "读取文件失败")
		return
	}
	rows, err := parseImportRows(header.Filename, data)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(rows) < 2 {
		writeError(w, http.StatusBadRequest, "文件没有可导入的数据行")
		return
	}
	sc := s.scope(r)
	formProjectID := strings.TrimSpace(r.FormValue("project_id"))
	if formProjectID != "" && !s.projectAccessible(formProjectID, sc) {
		writeError(w, http.StatusBadRequest, "所选项目不存在或无权访问")
		return
	}
	projects := s.accessibleProjects(sc)
	byID := map[string]model.Project{}
	byName := map[string]model.Project{}
	for _, p := range projects {
		byID[p.ID] = p
		byName[p.Name] = p
	}
	colIndex := map[string]int{}
	for i, h := range rows[0] {
		key := normalizeImportHeader(h)
		if key != "" {
			if _, exists := colIndex[key]; !exists {
				colIndex[key] = i
			}
		}
	}
	if _, ok := colIndex["name"]; !ok {
		writeError(w, http.StatusBadRequest, "缺少必需列：资产名称")
		return
	}
	if _, ok := colIndex["host"]; !ok {
		writeError(w, http.StatusBadRequest, "缺少必需列：主机地址")
		return
	}
	existingAssets, _ := s.store.ListAssets()
	existing := map[string]*model.Asset{}
	for i := range existingAssets {
		a := existingAssets[i]
		if !s.assetVisible(&a, sc) {
			continue
		}
		port := a.Port
		if port == 0 {
			port = 22
		}
		existing[fmt.Sprintf("%s|%s|%d", a.ProjectID, strings.ToLower(strings.TrimSpace(a.Host)), port)] = &a
	}
	type rowError struct {
		Row   int    `json:"row"`
		Error string `json:"error"`
	}
	created, updated := 0, 0
	errs := make([]rowError, 0)
	for ri := 1; ri < len(rows); ri++ {
		row := rows[ri]
		cell := func(key string) string {
			if idx, ok := colIndex[key]; ok && idx < len(row) {
				return strings.TrimSpace(row[idx])
			}
			return ""
		}
		if strings.TrimSpace(strings.Join(row, "")) == "" {
			continue
		}
		projectID := formProjectID
		if projectID == "" {
			pv := cell("project")
			if p, ok := byID[pv]; ok {
				projectID = p.ID
			} else if p, ok := byName[pv]; ok {
				projectID = p.ID
			}
		}
		project, ok := byID[projectID]
		if !ok {
			errs = append(errs, rowError{Row: ri + 1, Error: "未指定有效所属项目"})
			continue
		}
		name := cell("name")
		host := cell("host")
		if name == "" || host == "" {
			errs = append(errs, rowError{Row: ri + 1, Error: "资产名称和主机地址不能为空"})
			continue
		}
		port := 0
		if pv := cell("port"); pv != "" {
			n, perr := strconv.Atoi(pv)
			if perr != nil || n < 1 || n > 65535 {
				errs = append(errs, rowError{Row: ri + 1, Error: "端口无效"})
				continue
			}
			port = n
		}
		osName, ok := normalizeAssetOSInput(cell("os"))
		if !ok {
			errs = append(errs, rowError{Row: ri + 1, Error: "操作系统仅支持 linux 或 windows"})
			continue
		}
		assetType := mapImportLabel(cell("asset_type"), importTypeMap)
		if assetType == "" {
			assetType = "server"
		}
		dbType, ok := normalizeAssetDBType(assetType, cell("db_type"))
		if !ok {
			errs = append(errs, rowError{Row: ri + 1, Error: "数据库类型仅支持 mysql、postgresql、redis 或 mongodb"})
			continue
		}
		if port == 0 {
			port = defaultPortForAsset(osName, assetType, dbType)
		}
		authTypeRaw := cell("auth_type")
		authType := ""
		if authTypeRaw != "" {
			if m, ok := importAuthMap[strings.ToLower(authTypeRaw)]; ok {
				authType = m
			} else if m, ok := importAuthMap[authTypeRaw]; ok {
				authType = m
			} else {
				errs = append(errs, rowError{Row: ri + 1, Error: "认证方式仅支持 password/key 或 密码/私钥"})
				continue
			}
		}
		password := cell("password")
		privateKey := cell("private_key")
		passphrase := cell("passphrase")
		if authType == "" {
			if privateKey != "" {
				authType = "key"
			} else if password != "" {
				authType = "password"
			}
		}
		key := fmt.Sprintf("%s|%s|%d", project.ID, strings.ToLower(host), port)
		a := existing[key]
		isNew := a == nil
		if isNew {
			a = &model.Asset{}
		}
		a.ProjectID = project.ID
		a.ProjectName = project.Name
		a.Name = name
		a.Host = host
		a.Port = port
		a.OS = osName
		a.AssetType = assetType
		a.DBType = dbType
		if v := cell("environment"); v != "" {
			a.Environment = mapImportLabel(v, importEnvMap)
		}
		if v := cell("owner"); v != "" {
			a.Owner = v
		}
		if v := cell("department"); v != "" {
			a.Department = v
		}
		if v := cell("criticality"); v != "" {
			a.Criticality = mapImportLabel(v, importCritMap)
		}
		if idx, ok := colIndex["tags"]; ok && idx < len(row) {
			a.Tags = splitImportTags(row[idx])
		}
		if v := cell("username"); v != "" {
			a.Username = v
		}
		if authType != "" {
			a.AuthType = authType
		}
		if password != "" {
			a.Password = password
		}
		if privateKey != "" {
			a.PrivateKey = privateKey
		}
		if passphrase != "" {
			a.Passphrase = passphrase
		}
		if idx, ok := colIndex["enabled"]; ok && idx < len(row) {
			a.Enabled = parseImportEnabled(row[idx])
		} else if isNew {
			a.Enabled = true
		}
		if v := cell("description"); v != "" {
			a.Description = v
		}
		if err := s.store.SaveAsset(a); err != nil {
			errs = append(errs, rowError{Row: ri + 1, Error: "保存失败: " + err.Error()})
			continue
		}
		existing[key] = a
		if isNew {
			created++
		} else {
			updated++
		}
	}
	if created+updated > 0 {
		s.resetAgentSessions()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"created":    created,
		"updated":    updated,
		"total":      created + updated,
		"errors":     errs,
		"project_id": formProjectID,
	})
}

// handleAssetImportTemplate downloads a CSV template with headers and one sample row.
func (s *Server) handleAssetImportTemplate(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	buf.Write([]byte{0xef, 0xbb, 0xbf})
	cw := csv.NewWriter(&buf)
	_ = cw.Write(importAssetHeaders)
	_ = cw.Write([]string{
		"核心业务服务器-01", "192.168.1.10", "22", "linux", "server", "production",
		"张三", "信息科技部", "high", "核心,生产", "root", "password",
		"ReplaceWithPassword", "", "", "true", "数据库与应用服务器", "",
	})
	cw.Flush()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="asset-import-template.csv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
