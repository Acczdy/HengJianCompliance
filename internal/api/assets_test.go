package api

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"data-security-assessor/internal/asset"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/store"
)

func newTestAPIServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := asset.New(st, retrieval.New(st))
	s := &Server{store: st, asset: svc, mux: http.NewServeMux()}
	s.routes()
	return s, st
}

func doAPI(t *testing.T, s *Server, method, path string, body any) (int, []byte) {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	return w.Code, w.Body.Bytes()
}

func closedTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return p
}

func TestAssetsAPICRUDListAndTest(t *testing.T) {
	s, st := newTestAPIServer(t)
	proj := &model.Project{ID: "proj-api", Name: "接口项目"}
	if err := st.SaveProject(proj); err != nil {
		t.Fatal(err)
	}
	port := closedTCPPort(t)

	// Validation: missing project / name / host.
	if code, _ := doAPI(t, s, "POST", "/api/assets", map[string]any{"project_id": "nope", "name": "x", "host": "1.1.1.1"}); code != http.StatusBadRequest {
		t.Fatalf("missing project code = %d", code)
	}
	if code, _ := doAPI(t, s, "POST", "/api/assets", map[string]any{"project_id": proj.ID, "name": "", "host": "1.1.1.1"}); code != http.StatusBadRequest {
		t.Fatalf("empty name code = %d", code)
	}
	if code, _ := doAPI(t, s, "POST", "/api/assets", map[string]any{"project_id": proj.ID, "name": "x", "host": ""}); code != http.StatusBadRequest {
		t.Fatalf("empty host code = %d", code)
	}

	code, raw := doAPI(t, s, "POST", "/api/assets", map[string]any{
		"project_id":  proj.ID,
		"name":        "web-api-01",
		"host":        "127.0.0.1",
		"port":        port,
		"username":    "root",
		"password":    "ApiSecretPwd!",
		"tags":        []string{"web", "prod"},
		"environment": "production",
		"asset_type":  "server",
	})
	if code != http.StatusOK {
		t.Fatalf("create asset code = %d body=%s", code, raw)
	}
	if strings.Contains(string(raw), "ApiSecretPwd!") {
		t.Fatalf("create response leaked password: %s", raw)
	}
	var created struct {
		Asset  model.Asset           `json:"asset"`
		Ledger model.AssetLedgerItem `json:"ledger"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if created.Asset.ID == "" || created.Asset.Port != port || created.Asset.OS != "linux" || !created.Asset.Enabled || !created.Asset.HasPassword {
		t.Fatalf("created asset wrong: %+v", created.Asset)
	}
	if created.Asset.ProjectName != proj.Name || created.Ledger.AssessmentStatus != "未测评" {
		t.Fatalf("created ledger/asset metadata wrong: %+v / %+v", created.Asset, created.Ledger)
	}
	id := created.Asset.ID

	// Stored password remains server-side.
	stored, err := st.GetAsset(id)
	if err != nil || stored.Password != "ApiSecretPwd!" {
		t.Fatalf("stored secret missing: %+v err=%v", stored, err)
	}

	// List + filters.
	code, raw = doAPI(t, s, "GET", "/api/assets?project_id="+proj.ID+"&keyword=web&status=未测评&os=linux&asset_type=server&environment=production", nil)
	if code != http.StatusOK {
		t.Fatalf("list code = %d", code)
	}
	var listed struct {
		Assets []model.AssetLedgerItem `json:"assets"`
		Total  int                     `json:"total"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil {
		t.Fatal(err)
	}
	if listed.Total != 1 || len(listed.Assets) != 1 || listed.Assets[0].Password != "" {
		t.Fatalf("list result wrong: %+v", listed)
	}
	if code, raw = doAPI(t, s, "GET", "/api/assets?project_id="+proj.ID+"&status=符合", nil); code != http.StatusOK || !strings.Contains(string(raw), `"total":0`) {
		t.Fatalf("filter status 符合 should be empty: %s", raw)
	}

	// GET one.
	if code, raw = doAPI(t, s, "GET", "/api/assets/"+id, nil); code != http.StatusOK || strings.Contains(string(raw), "ApiSecretPwd!") {
		t.Fatalf("get asset wrong: code=%d body=%s", code, raw)
	}

	// Update: masked password preserves existing secret, fields update.
	code, raw = doAPI(t, s, "PUT", "/api/assets/"+id, map[string]any{
		"name":     "web-api-01-renamed",
		"password": "••••••••",
		"enabled":  true,
	})
	if code != http.StatusOK {
		t.Fatalf("update code = %d body=%s", code, raw)
	}
	stored, _ = st.GetAsset(id)
	if stored.Password != "ApiSecretPwd!" || stored.Name != "web-api-01-renamed" {
		t.Fatalf("update lost secret or name: %+v", stored)
	}
	if strings.Contains(string(raw), "ApiSecretPwd!") {
		t.Fatalf("update response leaked password")
	}

	// Check catalog.
	code, raw = doAPI(t, s, "GET", "/api/assets/check-catalog?os=linux", nil)
	if code != http.StatusOK {
		t.Fatalf("catalog code = %d", code)
	}
	var cat struct {
		Checks []model.CheckDefinition `json:"checks"`
		Total  int                     `json:"total"`
	}
	if err := json.Unmarshal(raw, &cat); err != nil {
		t.Fatal(err)
	}
	if cat.Total < 10 || len(cat.Checks) != cat.Total {
		t.Fatalf("catalog result wrong: total=%d", cat.Total)
	}

	// Test connection (closed port -> ok=false, HTTP 200).
	code, raw = doAPI(t, s, "POST", "/api/assets/"+id+"/test", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("test connection code = %d body=%s", code, raw)
	}
	var testResp struct {
		OK        bool   `json:"ok"`
		Message   string `json:"message"`
		LatencyMs int64  `json:"latency_ms"`
		Error     string `json:"error"`
	}
	if err := json.Unmarshal(raw, &testResp); err != nil {
		t.Fatal(err)
	}
	if testResp.OK || testResp.Error == "" || strings.Contains(string(raw), "ApiSecretPwd!") {
		t.Fatalf("test connection result wrong: %+v raw=%s", testResp, raw)
	}

	// Delete.
	if code, raw = doAPI(t, s, "DELETE", "/api/assets/"+id, nil); code != http.StatusOK || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("delete failed: code=%d body=%s", code, raw)
	}
	if code, _ = doAPI(t, s, "GET", "/api/assets/"+id, nil); code != http.StatusNotFound {
		t.Fatalf("get deleted asset code = %d", code)
	}
}

func TestAssetsAPIAssessAndGraph(t *testing.T) {
	s, st := newTestAPIServer(t)
	proj := &model.Project{ID: "proj-assess-api", Name: "远程核查项目"}
	if err := st.SaveProject(proj); err != nil {
		t.Fatal(err)
	}
	port := closedTCPPort(t)
	code, raw := doAPI(t, s, "POST", "/api/assets", map[string]any{
		"project_id": proj.ID, "name": "host-01", "host": "127.0.0.1", "port": port, "username": "root", "password": "AssessSecret!",
	})
	if code != http.StatusOK {
		t.Fatalf("create asset failed: %s", raw)
	}
	var created struct {
		Asset model.Asset `json:"asset"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}

	// Assess validation.
	if code, _ := doAPI(t, s, "POST", "/api/assets/assess", map[string]any{"project_id": ""}); code != http.StatusBadRequest {
		t.Fatalf("assess empty project code = %d", code)
	}
	if code, _ := doAPI(t, s, "POST", "/api/assets/assess", map[string]any{"project_id": proj.ID, "asset_ids": []string{"missing"}}); code != http.StatusBadRequest {
		t.Fatalf("assess missing asset code = %d", code)
	}

	code, raw = doAPI(t, s, "POST", "/api/assets/assess", map[string]any{
		"project_id": proj.ID,
		"asset_ids":  []string{created.Asset.ID},
		"check_ids":  []string{"linux_host_info"},
		"trigger":    "api",
	})
	if code != http.StatusOK {
		t.Fatalf("assess start code = %d body=%s", code, raw)
	}
	if strings.Contains(string(raw), "AssessSecret!") {
		t.Fatalf("assess response leaked secret")
	}
	var start struct {
		JobID         string `json:"job_id"`
		Running       bool   `json:"running"`
		TotalAssets   int    `json:"total_assets"`
		MaskSensitive bool   `json:"mask_sensitive"`
	}
	if err := json.Unmarshal(raw, &start); err != nil {
		t.Fatal(err)
	}
	if start.JobID == "" || !start.Running || start.TotalAssets != 1 || !start.MaskSensitive {
		t.Fatalf("assess start response wrong: %+v", start)
	}

	// Poll status until finished.
	deadline := time.Now().Add(6 * time.Second)
	var status struct {
		model.AssessmentProgress
		AssetCount     int            `json:"asset_count"`
		AssetsByStatus map[string]int `json:"assets_by_status"`
	}
	for time.Now().Before(deadline) {
		code, raw = doAPI(t, s, "GET", "/api/assets/assess/status?project_id="+proj.ID, nil)
		if code != http.StatusOK {
			t.Fatalf("status code = %d body=%s", code, raw)
		}
		status = struct {
			model.AssessmentProgress
			AssetCount     int            `json:"asset_count"`
			AssetsByStatus map[string]int `json:"assets_by_status"`
		}{}
		if err := json.Unmarshal(raw, &status); err != nil {
			t.Fatal(err)
		}
		if !status.Running {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if status.Running || status.Percent != 100 || status.JobID != start.JobID {
		t.Fatalf("final status wrong: %+v", status)
	}
	if status.AssetCount != 1 || status.AssetsByStatus["测评异常"] != 1 {
		t.Fatalf("status assets summary wrong: %+v", status)
	}
	if strings.Contains(string(raw), "AssessSecret!") {
		t.Fatalf("status response leaked secret")
	}

	// Runs list + get.
	code, raw = doAPI(t, s, "GET", "/api/assets/runs?project_id="+proj.ID+"&asset_id="+created.Asset.ID+"&limit=5", nil)
	if code != http.StatusOK {
		t.Fatalf("runs code = %d", code)
	}
	var runsResp struct {
		Runs  []model.AssetCheckRun `json:"runs"`
		Total int                   `json:"total"`
	}
	if err := json.Unmarshal(raw, &runsResp); err != nil {
		t.Fatal(err)
	}
	if runsResp.Total != 1 || len(runsResp.Runs) != 1 || runsResp.Runs[0].Status != "failed" {
		t.Fatalf("runs response wrong: %+v", runsResp)
	}
	runID := runsResp.Runs[0].ID
	code, raw = doAPI(t, s, "GET", "/api/assets/runs/"+runID, nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"run"`) {
		t.Fatalf("get run wrong: code=%d body=%s", code, raw)
	}
	if code, _ = doAPI(t, s, "GET", "/api/assets/runs/missing", nil); code != http.StatusNotFound {
		t.Fatalf("missing run code = %d", code)
	}

	// Graph: asset mode.
	code, raw = doAPI(t, s, "GET", "/api/graph?project_id="+proj.ID+"&mode=asset&asset_id="+created.Asset.ID, nil)
	if code != http.StatusOK {
		t.Fatalf("graph code = %d body=%s", code, raw)
	}
	var graph model.GraphResponse
	if err := json.Unmarshal(raw, &graph); err != nil {
		t.Fatal(err)
	}
	if graph.Mode != "asset" || graph.ProjectID != proj.ID || len(graph.Nodes) < 3 {
		t.Fatalf("graph response wrong: %+v", graph)
	}
	if strings.Contains(string(raw), "AssessSecret!") {
		t.Fatalf("graph leaked secret")
	}
	// Graph: indicator mode without standard -> hint, 200.
	code, raw = doAPI(t, s, "GET", "/api/graph?project_id="+proj.ID+"&mode=indicator", nil)
	if code != http.StatusOK {
		t.Fatalf("indicator graph code = %d body=%s", code, raw)
	}
	if !strings.Contains(string(raw), "尚未绑定") {
		t.Fatalf("indicator graph hint missing: %s", raw)
	}
	if code, _ = doAPI(t, s, "GET", "/api/graph?project_id=missing", nil); code != http.StatusNotFound {
		t.Fatalf("graph missing project code = %d", code)
	}

	// Project summary includes asset counts.
	code, raw = doAPI(t, s, "GET", "/api/projects/"+proj.ID, nil)
	if code != http.StatusOK {
		t.Fatalf("get project code = %d body=%s", code, raw)
	}
	if !strings.Contains(string(raw), `"asset_count":1`) || !strings.Contains(string(raw), "测评异常") {
		t.Fatalf("project summary missing asset info: %s", raw)
	}
}

func TestWindowsCollectorAPIScriptAndImport(t *testing.T) {
	s, st := newTestAPIServer(t)
	proj := &model.Project{ID: "proj-win-collector-api", Name: "Windows采集"}
	if err := st.SaveProject(proj); err != nil {
		t.Fatal(err)
	}
	a := &model.Asset{
		ID: "asset-win-collector-api", ProjectID: proj.ID, Name: "win-01", Host: "192.168.10.5", Port: 22,
		OS: "windows", Username: "admin", Password: "WinSecret!", Enabled: true,
	}
	if err := st.SaveAsset(a); err != nil {
		t.Fatal(err)
	}
	if code, raw := doAPI(t, s, "GET", "/api/assets/windows-collector.ps1", nil); code != http.StatusOK || !strings.Contains(string(raw), "hengjian-windows-collector") {
		t.Fatalf("collector script: code=%d body=%s", code, raw)
	}
	payload := map[string]any{
		"format": "hengjian-windows-collector", "version": 1, "computer_name": "WIN-TEST",
		"checks": map[string]string{
			"win_os_info":           "Caption : Microsoft Windows Server 2022\n",
			"win_password_policy":   "Minimum password length: 12\nMaximum password age (days): 90\n",
			"win_firewall":          "Domain True\nPrivate True\nPublic True\n",
			"win_hotfix":            "KB5034441 1/10/2025\n",
			"win_local_admins":      "HOST\\Administrator\n",
			"win_account_lockout":   "Lockout threshold: 5\n",
			"win_accounts_guest":    "USER|Administrator|True|True|S-1-5-21-1-500\n",
			"win_uac":               "EnableLUA : 1\n",
			"win_remote_desktop":    "fDenyTSConnections=1\n",
			"win_smb_config":        "EnableSMB1Protocol=False\nRequireSecuritySignature=True\n",
			"win_audit_policy":      "\"Logon\",\"Logon\",\"Success and Failure\"\n",
			"win_event_log":         "LOG|Security|True|104857600|Circular\n",
			"win_defender":          "DEFENDER|AntivirusEnabled=True|RealTimeProtectionEnabled=True|SignatureAge=1\n",
			"win_services_risky":    "",
			"win_shares":            "",
			"win_secure_boot":       "SecureBoot=True\n",
			"win_bitlocker":         "VOL|C:|On|100\n",
			"win_backup_shadow":     "FEATURE|Windows-Server-Backup|Installed\n",
			"win_residual_info":     "NoLMHash=1\nClearPageFileAtShutdown=1\n",
			"win_database_services": "",
			"win_web_middleware":    "",
		},
	}
	code, raw := doAPI(t, s, "POST", "/api/assets/"+a.ID+"/collector-result", payload)
	if code != http.StatusOK || strings.Contains(string(raw), "WinSecret!") {
		t.Fatalf("import collector result: code=%d body=%s", code, raw)
	}
	if !strings.Contains(string(raw), `"trigger":"local_collector"`) || !strings.Contains(string(raw), `"evidence_doc_id":"doc-`) {
		t.Fatalf("import response missing run/evidence: %s", raw)
	}
}

func TestAssetsAPIAllowsWindowsRDPPort(t *testing.T) {
	s, st := newTestAPIServer(t)
	proj := &model.Project{ID: "proj-win-rdp", Name: "Windows RDP"}
	if err := st.SaveProject(proj); err != nil {
		t.Fatal(err)
	}
	code, raw := doAPI(t, s, "POST", "/api/assets", map[string]any{
		"project_id": proj.ID, "name": "win-rdp", "host": "192.168.1.5", "port": 3389, "os": "windows",
	})
	if code != http.StatusOK {
		t.Fatalf("windows 3389 should be accepted: code=%d body=%s", code, raw)
	}
	var created struct {
		Asset model.Asset `json:"asset"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if created.Asset.Port != 3389 || created.Asset.OS != "windows" {
		t.Fatalf("created windows asset wrong: %+v", created.Asset)
	}
}

func TestDatabaseAssetCreateAndCatalog(t *testing.T) {
	s, st := newTestAPIServer(t)
	proj := &model.Project{ID: "proj-db-api", Name: "数据库项目"}
	if err := st.SaveProject(proj); err != nil {
		t.Fatal(err)
	}
	code, raw := doAPI(t, s, "POST", "/api/assets", map[string]any{
		"project_id": proj.ID, "name": "pg-01", "host": "192.168.1.20",
		"os": "linux", "asset_type": "database", "db_type": "postgresql", "username": "auditor", "password": "DbPass123!",
	})
	if code != http.StatusOK {
		t.Fatalf("create db asset: code=%d body=%s", code, raw)
	}
	var created struct {
		Asset model.Asset `json:"asset"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if created.Asset.AssetType != "database" || created.Asset.DBType != "postgresql" || created.Asset.Port != 5432 {
		t.Fatalf("db asset fields wrong: %+v", created.Asset)
	}
	if strings.Contains(string(raw), "DbPass123!") {
		t.Fatalf("db asset response leaked password")
	}
	if code, raw := doAPI(t, s, "POST", "/api/assets", map[string]any{
		"project_id": proj.ID, "name": "bad-db", "host": "192.168.1.21",
		"asset_type": "database", "db_type": "sqlite",
	}); code != http.StatusBadRequest {
		t.Fatalf("invalid db_type code=%d body=%s", code, raw)
	}
	code, raw = doAPI(t, s, "GET", "/api/assets/check-catalog?asset_type=database&db_type=postgresql", nil)
	if code != http.StatusOK {
		t.Fatalf("catalog code=%d", code)
	}
	var cat struct {
		Checks []model.CheckDefinition `json:"checks"`
		Total  int                     `json:"total"`
	}
	if err := json.Unmarshal(raw, &cat); err != nil {
		t.Fatal(err)
	}
	if cat.Total < 6 || len(cat.Checks) != cat.Total {
		t.Fatalf("db catalog wrong: total=%d", cat.Total)
	}
}
