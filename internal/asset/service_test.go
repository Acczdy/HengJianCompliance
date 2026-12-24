package asset

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/store"
)

func newTestSvc(t *testing.T) (*Service, *store.Store, *retrieval.Service) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	retr := retrieval.New(st)
	return New(st, retr), st, retr
}

func mustSaveProject(t *testing.T, st *store.Store, p *model.Project) *model.Project {
	t.Helper()
	if err := st.SaveProject(p); err != nil {
		t.Fatal(err)
	}
	return p
}

func mustSaveAsset(t *testing.T, st *store.Store, a *model.Asset) *model.Asset {
	t.Helper()
	if a.OS == "" {
		a.OS = "linux"
	}
	if !a.Enabled {
		a.Enabled = true
	}
	if err := st.SaveAsset(a); err != nil {
		t.Fatal(err)
	}
	return a
}

func closedLocalPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func findNode(resp *model.GraphResponse, id string) *model.GraphNode {
	for i := range resp.Nodes {
		if resp.Nodes[i].ID == id {
			return &resp.Nodes[i]
		}
	}
	return nil
}

func TestListLedgerStatusesAndMasking(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	p := mustSaveProject(t, st, &model.Project{ID: "proj-ledger", Name: "台账项目"})
	other := mustSaveProject(t, st, &model.Project{ID: "proj-other", Name: "其他项目"})

	a1 := mustSaveAsset(t, st, &model.Asset{
		ProjectID: p.ID, Name: "web-01", Host: "10.0.0.1", Port: 22, OS: "linux",
		Username: "ops", AuthType: "key", Password: "SuperSecretPwd!",
		PrivateKey: "-----BEGIN PRIVATE KEY-----\nPRIVATEKEYDATA\n-----END PRIVATE KEY-----", Passphrase: "KeyPass!",
	})
	a2 := mustSaveAsset(t, st, &model.Asset{ProjectID: p.ID, Name: "db-01", Host: "10.0.0.2", Port: 22, OS: "linux"})
	a3 := mustSaveAsset(t, st, &model.Asset{ProjectID: p.ID, Name: "app-01", Host: "10.0.0.3", Port: 22, OS: "linux"})
	a4 := mustSaveAsset(t, st, &model.Asset{ProjectID: p.ID, Name: "stale-01", Host: "10.0.0.4", Port: 22, OS: "linux"})
	a5 := mustSaveAsset(t, st, &model.Asset{ProjectID: p.ID, Name: "running-01", Host: "10.0.0.5", Port: 22, OS: "linux"})
	mustSaveAsset(t, st, &model.Asset{ProjectID: other.ID, Name: "other-01", Host: "10.0.0.9", Port: 22, OS: "linux"})

	// a1: done, 不符合
	fin := time.Now()
	run1 := &model.AssetCheckRun{
		AssetID: a1.ID, AssetName: a1.Name, AssetHost: a1.Host, ProjectID: p.ID, ProjectName: p.Name,
		Status: "done", Total: 2, Completed: 2, Passed: 1, Failed: 1, Conclusion: "不符合", RiskLevel: "high",
		Results: []model.AssetCheckResult{
			{CheckID: "linux_ssh_config", Status: "fail", Severity: "high", Summary: "x"},
			{CheckID: "linux_host_info", Status: "pass", Severity: "info", Summary: "y"},
		},
		StartedAt: time.Now().Add(-time.Hour), FinishedAt: &fin,
	}
	if err := st.SaveAssetCheckRun(run1); err != nil {
		t.Fatal(err)
	}
	// a2: failed
	run2 := &model.AssetCheckRun{
		AssetID: a2.ID, AssetName: a2.Name, ProjectID: p.ID, Status: "failed", Error: "connect failed",
		Conclusion: "测评异常", RiskLevel: "high", Total: 12, StartedAt: time.Now().Add(-30 * time.Minute),
	}
	if err := st.SaveAssetCheckRun(run2); err != nil {
		t.Fatal(err)
	}
	// a3: done 符合
	run3 := &model.AssetCheckRun{
		AssetID: a3.ID, AssetName: a3.Name, ProjectID: p.ID, Status: "done",
		Total: 1, Completed: 1, Passed: 1, Conclusion: "符合", RiskLevel: "low",
		Results:   []model.AssetCheckResult{{CheckID: "linux_host_info", Status: "pass", Severity: "info"}},
		StartedAt: time.Now().Add(-20 * time.Minute), FinishedAt: &fin,
	}
	if err := st.SaveAssetCheckRun(run3); err != nil {
		t.Fatal(err)
	}
	// a4: stale running run with no active job -> 测评异常
	run4 := &model.AssetCheckRun{
		AssetID: a4.ID, AssetName: a4.Name, ProjectID: p.ID, Status: "running",
		Total: 12, Completed: 2, CurrentCheckID: "linux_accounts", CurrentCheckTitle: "账号与口令状态（UID 0 / 空口令）",
		StartedAt: time.Now().Add(-10 * time.Minute),
	}
	if err := st.SaveAssetCheckRun(run4); err != nil {
		t.Fatal(err)
	}
	// a5: active job with running run
	run5 := &model.AssetCheckRun{
		AssetID: a5.ID, AssetName: a5.Name, ProjectID: p.ID, Status: "running",
		Total: 12, Completed: 3, Passed: 3, CurrentCheckID: "linux_ssh_config", CurrentCheckTitle: "SSH 服务安全配置",
		StartedAt: time.Now().Add(-5 * time.Minute),
	}
	if err := st.SaveAssetCheckRun(run5); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	svc.mu.Lock()
	svc.jobs[p.ID] = &projectJob{
		progress: model.AssessmentProgress{
			Running: true, JobID: "job-test", ProjectID: p.ID, TotalAssets: 1, TotalChecks: 12,
			CompletedChecks: 3, CurrentAssetID: a5.ID, CurrentAssetName: a5.Name,
			CurrentCheckID: "linux_ssh_config", CurrentCheckTitle: "SSH 服务安全配置",
			Percent: 25, StartedAt: &now,
		},
		assetIDs: map[string]bool{a5.ID: true},
	}
	svc.mu.Unlock()

	items, err := svc.ListLedger(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 5 {
		t.Fatalf("ledger items = %d, want 5", len(items))
	}
	byID := map[string]model.AssetLedgerItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	if got := byID[a1.ID]; got.AssessmentStatus != "不符合" || got.LastRunID != run1.ID || got.Failed != 1 || got.Passed != 1 || got.RiskCounts["high"] != 1 {
		t.Errorf("a1 ledger wrong: %+v", got)
	}
	if got := byID[a2.ID]; got.AssessmentStatus != "测评异常" || got.Running || got.LastRunID != run2.ID {
		t.Errorf("a2 ledger wrong: %+v", got)
	}
	if got := byID[a3.ID]; got.AssessmentStatus != "符合" || got.LastRunID != run3.ID {
		t.Errorf("a3 ledger wrong: %+v", got)
	}
	if got := byID[a4.ID]; got.AssessmentStatus != "测评异常" || got.Running {
		t.Errorf("a4 stale running should be 测评异常: %+v", got)
	}
	if got := byID[a5.ID]; got.AssessmentStatus != "测评中" || !got.Running || got.Progress != 25 || got.LastRunID != run5.ID || got.CurrentCheck == "" {
		t.Errorf("a5 active ledger wrong: %+v", got)
	}
	// Credentials always masked.
	for _, it := range items {
		if it.Password != "" || it.PrivateKey != "" || it.Passphrase != "" {
			t.Errorf("credentials leaked in ledger item %s", it.Name)
		}
	}
	if !byID[a1.ID].HasPassword || !byID[a1.ID].HasPrivateKey {
		t.Errorf("has_password/has_private_key flags not set: %+v", byID[a1.ID])
	}
	blob, _ := json.Marshal(items)
	for _, secret := range []string{"SuperSecretPwd!", "PRIVATEKEYDATA", "KeyPass!"} {
		if strings.Contains(string(blob), secret) {
			t.Errorf("secret %q leaked in ledger JSON", secret)
		}
	}
	// Project filter.
	all, err := svc.ListLedger("")
	if err != nil || len(all) != 6 {
		t.Fatalf("all ledger = %d, err=%v", len(all), err)
	}
	// ActiveStatus copies.
	st0 := svc.ActiveStatus("no-such-project")
	if st0.Running || st0.JobID != "" {
		t.Fatalf("unknown project status not zero: %+v", st0)
	}
	active := svc.ActiveStatus(p.ID)
	if !active.Running || active.JobID != "job-test" {
		t.Fatalf("active status wrong: %+v", active)
	}
}

func TestEffectiveMaskSwitch(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	if !svc.effectiveMask(nil) {
		t.Fatalf("default mask should be enabled")
	}
	f := false
	if err := st.SaveConfig(model.AppConfig{SensitiveSanitize: &f}); err != nil {
		t.Fatal(err)
	}
	if svc.effectiveMask(nil) {
		t.Fatalf("mask should follow config switch false")
	}
	tr := true
	if !svc.effectiveMask(&tr) {
		t.Fatalf("maskOverride should win")
	}
}

func TestRunAssetAssessmentConnectionFailure(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	p := mustSaveProject(t, st, &model.Project{ID: "proj-run", Name: "远程核查项目"})
	port := closedLocalPort(t)
	a := mustSaveAsset(t, st, &model.Asset{
		ProjectID: p.ID, Name: "unreachable-01", Host: "127.0.0.1", Port: port, OS: "linux",
		Username: "root", Password: "S3cretPass!",
	})

	run, err := svc.RunAssetAssessment(context.Background(), *a, []string{"linux_ssh_config"}, nil, "manual")
	if err != nil {
		t.Fatalf("RunAssetAssessment returned error: %v", err)
	}
	if run == nil || run.Status != "failed" || run.Conclusion != "测评异常" {
		t.Fatalf("expected failed run with 测评异常: %+v", run)
	}
	if run.Error == "" || strings.Contains(run.Error, "S3cretPass!") {
		t.Errorf("unsafe or empty error: %q", run.Error)
	}
	if run.ID == "" || run.FinishedAt == nil || run.Sanitized != true {
		t.Errorf("run metadata wrong: %+v", run)
	}
	if run.EvidenceDocID != "" {
		t.Errorf("failed run should not create evidence: %q", run.EvidenceDocID)
	}
	docs, _ := st.ListEvidence()
	if len(docs) != 0 {
		t.Errorf("evidence docs = %d, want 0", len(docs))
	}
	persisted, err := svc.GetRun(run.ID)
	if err != nil || persisted.Status != "failed" {
		t.Fatalf("run not persisted: %+v err=%v", persisted, err)
	}
	items, _ := svc.ListLedger(p.ID)
	if len(items) != 1 || items[0].AssessmentStatus != "测评异常" || items[0].LastError == "" {
		t.Fatalf("ledger after failed run: %+v", items)
	}
	runs, err := svc.ListRuns(p.ID, a.ID, 10)
	if err != nil || len(runs) != 1 || runs[0].ID != run.ID {
		t.Fatalf("ListRuns wrong: %+v err=%v", runs, err)
	}

	if _, err := svc.RunAssetAssessment(context.Background(), *a, []string{"does_not_exist"}, nil, "manual"); err == nil {
		t.Fatalf("expected error for unknown check id")
	}

	// TestConnection must fail cleanly without leaking the password.
	msg, latency, terr := svc.TestConnection(*a)
	if terr == nil {
		t.Fatalf("expected connection error, got msg=%q", msg)
	}
	if strings.Contains(terr.Error(), "S3cretPass!") {
		t.Errorf("TestConnection leaked password: %v", terr)
	}
	if latency < 0 {
		t.Errorf("negative latency: %v", latency)
	}
}

func TestStartProjectAssessmentAsync(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	p := mustSaveProject(t, st, &model.Project{ID: "proj-job", Name: "异步项目"})
	port := closedLocalPort(t)
	a := mustSaveAsset(t, st, &model.Asset{
		ProjectID: p.ID, Name: "job-asset-01", Host: "127.0.0.1", Port: port, OS: "linux",
		Username: "root", Password: "jobsecret",
	})

	if _, err := svc.StartProjectAssessment("", nil, nil, nil, "manual"); err == nil {
		t.Fatal("expected error for empty project id")
	}
	if _, err := svc.StartProjectAssessment("missing-project", nil, nil, nil, "manual"); err == nil {
		t.Fatal("expected error for missing project")
	}
	if _, err := svc.StartProjectAssessment(p.ID, []string{"missing-asset"}, nil, nil, "manual"); err == nil {
		t.Fatal("expected error for missing asset")
	}

	jobID, err := svc.StartProjectAssessment(p.ID, nil, []string{"linux_host_info"}, nil, "manual")
	if err != nil {
		t.Fatalf("StartProjectAssessment: %v", err)
	}
	if jobID == "" {
		t.Fatal("empty job id")
	}
	deadline := time.Now().Add(6 * time.Second)
	var prog model.AssessmentProgress
	for time.Now().Before(deadline) {
		prog = svc.ActiveStatus(p.ID)
		if !prog.Running {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if prog.Running {
		t.Fatalf("job did not finish in time: %+v", prog)
	}
	if prog.JobID != jobID || prog.TotalAssets != 1 || prog.TotalChecks != 1 || prog.Percent != 100 || prog.FinishedAt == nil {
		t.Fatalf("unexpected final progress: %+v", prog)
	}
	if prog.Error == "" || strings.Contains(prog.Error, "jobsecret") {
		t.Errorf("progress error missing or leaking secret: %q", prog.Error)
	}
	runs, _ := svc.ListRuns(p.ID, "", 10)
	if len(runs) != 1 || runs[0].AssetID != a.ID || runs[0].Status != "failed" || runs[0].Conclusion != "测评异常" {
		t.Fatalf("async run not persisted as failed: %+v", runs)
	}
	items, _ := svc.ListLedger(p.ID)
	if len(items) != 1 || items[0].AssessmentStatus != "测评异常" {
		t.Fatalf("async ledger wrong: %+v", items)
	}

	// A running job blocks a second start for the same project.
	now := time.Now()
	svc.mu.Lock()
	svc.jobs[p.ID] = &projectJob{
		progress: model.AssessmentProgress{Running: true, JobID: "busy-job", ProjectID: p.ID, StartedAt: &now},
		assetIDs: map[string]bool{},
	}
	svc.mu.Unlock()
	if _, err := svc.StartProjectAssessment(p.ID, nil, nil, nil, "manual"); err == nil {
		t.Fatal("expected error while another job is running")
	}
}

func TestIngestEvidence(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	p := mustSaveProject(t, st, &model.Project{ID: "proj-ev", Name: "证据项目"})
	a := mustSaveAsset(t, st, &model.Asset{ProjectID: p.ID, Name: "ev-asset", Host: "10.1.1.1", Port: 2222, OS: "linux"})
	sanitized := true
	fin := time.Now()
	run := &model.AssetCheckRun{
		ID: "run-ev-1", AssetID: a.ID, AssetName: a.Name, ProjectID: p.ID, ProjectName: p.Name,
		Status: "done", Trigger: "manual", Sanitized: sanitized, Total: 2, Completed: 2,
		Passed: 1, Warnings: 1, Conclusion: "部分符合", RiskLevel: "medium",
		Results: []model.AssetCheckResult{
			{CheckID: "linux_ssh_config", Title: "SSH 服务安全配置", Category: "访问控制", StandardHint: "等保2.0 访问控制", Status: "warn", Severity: "medium", Summary: "SSH 配置存在风险项", Output: "permitrootlogin yes"},
			{CheckID: "linux_host_info", Title: "主机与操作系统信息", Category: "系统信息", Status: "info", Severity: "info", Summary: "操作系统：Ubuntu 22.04"},
		},
		StartedAt: fin, FinishedAt: &fin, UpdatedAt: fin,
	}
	docID, err := svc.ingestEvidence(run, *a)
	if err != nil || docID == "" {
		t.Fatalf("ingestEvidence: docID=%q err=%v", docID, err)
	}
	doc, err := st.GetEvidence(docID)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Source != "remote_check" || doc.AssetID != a.ID || doc.ProjectID != p.ID {
		t.Fatalf("evidence meta wrong: %+v", doc.EvidenceMeta)
	}
	if len(doc.Chunks) == 0 || !strings.Contains(doc.Text, "SSH 配置存在风险项") || !strings.Contains(doc.Text, "ev-asset") {
		shown := doc.Text
		if len(shown) > 300 {
			shown = shown[:300]
		}
		t.Fatalf("evidence text wrong: %s", shown)
	}
	savedProj, _ := st.GetProject(p.ID)
	found := false
	for _, id := range savedProj.DocIDs {
		if id == docID {
			found = true
		}
	}
	if !found {
		t.Fatalf("project doc_ids not updated: %+v", savedProj.DocIDs)
	}
	entries, _ := os.ReadDir(st.UploadsDir())
	if len(entries) == 0 {
		t.Fatalf("upload file not saved")
	}
}

func TestBuildGraphAssetMode(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	p := mustSaveProject(t, st, &model.Project{ID: "proj-graph", Name: "图谱项目"})
	a1 := mustSaveAsset(t, st, &model.Asset{ProjectID: p.ID, Name: "g-web", Host: "10.2.0.1", Port: 22, OS: "linux", Password: "GraphSecret1!"})
	a2 := mustSaveAsset(t, st, &model.Asset{ProjectID: p.ID, Name: "g-db", Host: "10.2.0.2", Port: 22, OS: "linux"})
	a3 := mustSaveAsset(t, st, &model.Asset{ProjectID: p.ID, Name: "g-new", Host: "10.2.0.3", Port: 22, OS: "linux"})

	fin := time.Now()
	// older run for a1 (should be superseded)
	older := &model.AssetCheckRun{
		AssetID: a1.ID, ProjectID: p.ID, Status: "done", Total: 1, Completed: 1, Failed: 1, Conclusion: "不符合",
		Results:   []model.AssetCheckResult{{CheckID: "linux_ssh_config", Title: "SSH", Status: "fail", Severity: "high", Summary: "old"}},
		StartedAt: time.Now().Add(-2 * time.Hour), FinishedAt: &fin,
	}
	if err := st.SaveAssetCheckRun(older); err != nil {
		t.Fatal(err)
	}
	newer := &model.AssetCheckRun{
		AssetID: a1.ID, ProjectID: p.ID, Status: "done", Total: 2, Completed: 2, Passed: 1, Warnings: 1, Conclusion: "部分符合",
		Results: []model.AssetCheckResult{
			{CheckID: "linux_ssh_config", Title: "SSH 服务安全配置", Status: "pass", Severity: "medium", Summary: "ok"},
			{CheckID: "linux_accounts", Title: "账号与口令状态（UID 0 / 空口令）", Status: "warn", Severity: "high", Summary: "warn"},
			{CheckID: "custom_extra_check", Title: "历史自定义检查", Status: "info", Severity: "info", Summary: "extra"},
		},
		StartedAt: time.Now().Add(-time.Hour), FinishedAt: &fin,
	}
	if err := st.SaveAssetCheckRun(newer); err != nil {
		t.Fatal(err)
	}
	a2run := &model.AssetCheckRun{
		AssetID: a2.ID, ProjectID: p.ID, Status: "failed", Conclusion: "测评异常", Error: "dial failed",
		StartedAt: time.Now().Add(-90 * time.Minute),
	}
	if err := st.SaveAssetCheckRun(a2run); err != nil {
		t.Fatal(err)
	}

	resp, err := svc.BuildGraph(p.ID, "", "asset")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Mode != "asset" || resp.ProjectID != p.ID || resp.ProjectName != p.Name || resp.Running {
		t.Fatalf("response header wrong: %+v", resp)
	}
	if len(resp.Nodes) != 1+3+len(Catalog("linux"))+1 {
		t.Fatalf("nodes = %d, want %d", len(resp.Nodes), 1+3+len(Catalog("linux"))+1)
	}
	projNode := findNode(resp, "project:"+p.ID)
	if projNode == nil || projNode.Type != "project" {
		t.Fatalf("missing project node")
	}
	if projNode.Status != "partial" {
		t.Fatalf("project node status = %q, want partial", projNode.Status)
	}
	wantAssetNode := findNode(resp, "asset:"+a1.ID)
	if wantAssetNode == nil || wantAssetNode.Status != "部分符合" || wantAssetNode.Meta["selected"] != true {
		t.Fatalf("selected asset node wrong (latest run should select a1): %+v", wantAssetNode)
	}
	if n := findNode(resp, "asset:"+a2.ID); n == nil || n.Status != "测评异常" {
		t.Fatalf("a2 asset node wrong: %+v", n)
	}
	if n := findNode(resp, "asset:"+a3.ID); n == nil || n.Status != "未测评" {
		t.Fatalf("a3 asset node wrong: %+v", n)
	}
	if n := findNode(resp, "check:linux_ssh_config"); n == nil || n.Status != "pass" {
		t.Fatalf("ssh check node wrong: %+v", n)
	}
	if n := findNode(resp, "check:linux_accounts"); n == nil || n.Status != "warn" {
		t.Fatalf("accounts check node wrong: %+v", n)
	}
	if n := findNode(resp, "check:linux_firewall"); n == nil || n.Status != "pending" {
		t.Fatalf("missing catalog check should be pending: %+v", n)
	}
	if n := findNode(resp, "check:custom_extra_check"); n == nil || n.Status != "info" {
		t.Fatalf("extra result node missing: %+v", n)
	}
	// project->3 assets + selected->catalog checks + selected->extra
	if len(resp.Edges) != 3+len(Catalog("linux"))+1 {
		t.Fatalf("edges = %d, want %d", len(resp.Edges), 3+len(Catalog("linux"))+1)
	}
	// No credentials in graph payload.
	blob, _ := json.Marshal(resp)
	if strings.Contains(string(blob), "GraphSecret1!") {
		t.Fatalf("graph leaked credentials")
	}

	// Explicit asset a2 (failed run): all checks pending.
	resp2, err := svc.BuildGraph(p.ID, a2.ID, "asset")
	if err != nil {
		t.Fatal(err)
	}
	if n := findNode(resp2, "asset:"+a2.ID); n == nil || n.Meta["selected"] != true {
		t.Fatalf("explicit selected asset not marked: %+v", n)
	}
	for _, def := range Catalog("linux") {
		if n := findNode(resp2, "check:"+def.ID); n == nil || n.Status != "pending" {
			t.Fatalf("check %s should be pending for failed run: %+v", def.ID, n)
		}
	}
	if _, err := svc.BuildGraph(p.ID, "no-such-asset", "asset"); err == nil {
		t.Fatal("expected error for unknown asset id")
	}

	// Running job: current asset checks use catalog pending/running states.
	now := time.Now()
	run3 := &model.AssetCheckRun{
		AssetID: a3.ID, ProjectID: p.ID, Status: "running", Total: len(Catalog("linux")),
		Completed: 1, Passed: 1, CurrentCheckID: "linux_ssh_config", CurrentCheckTitle: "SSH 服务安全配置",
		Results:   []model.AssetCheckResult{{CheckID: "linux_host_info", Status: "pass", Severity: "info", Summary: "ok"}},
		StartedAt: now,
	}
	if err := st.SaveAssetCheckRun(run3); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.jobs[p.ID] = &projectJob{
		progress: model.AssessmentProgress{
			Running: true, JobID: "graph-job", ProjectID: p.ID, TotalAssets: 1, TotalChecks: len(Catalog("linux")),
			CompletedChecks: 1, CurrentAssetID: a3.ID, CurrentAssetName: a3.Name,
			CurrentCheckID: "linux_ssh_config", CurrentCheckTitle: "SSH 服务安全配置", Percent: 8, StartedAt: &now,
		},
		assetIDs: map[string]bool{a3.ID: true},
	}
	svc.mu.Unlock()

	resp3, err := svc.BuildGraph(p.ID, "", "asset")
	if err != nil {
		t.Fatal(err)
	}
	if !resp3.Running || resp3.ActiveNodeID != "check:linux_ssh_config" {
		t.Fatalf("running graph header wrong: running=%v active=%q", resp3.Running, resp3.ActiveNodeID)
	}
	if n := findNode(resp3, "project:"+p.ID); n == nil || n.Status != "running" {
		t.Fatalf("running project node status wrong: %+v", n)
	}
	if n := findNode(resp3, "asset:"+a3.ID); n == nil || n.Meta["selected"] != true || n.Status != "测评中" {
		t.Fatalf("running selected asset wrong: %+v", n)
	}
	if n := findNode(resp3, "check:linux_ssh_config"); n == nil || n.Status != "running" {
		t.Fatalf("active check should be running: %+v", n)
	}
	if n := findNode(resp3, "check:linux_host_info"); n == nil || n.Status != "pass" {
		t.Fatalf("completed check should be pass: %+v", n)
	}
	if n := findNode(resp3, "check:linux_firewall"); n == nil || n.Status != "pending" {
		t.Fatalf("unstarted check should be pending: %+v", n)
	}

	// Project with no assets.
	empty := mustSaveProject(t, st, &model.Project{ID: "proj-empty", Name: "空项目"})
	respEmpty, err := svc.BuildGraph(empty.ID, "", "asset")
	if err != nil {
		t.Fatal(err)
	}
	if len(respEmpty.Nodes) != 1 || respEmpty.Nodes[0].Type != "project" || len(respEmpty.Edges) != 0 {
		t.Fatalf("empty asset graph wrong: %+v", respEmpty)
	}
	if !strings.Contains(respEmpty.Progress.Label, "暂无") {
		t.Fatalf("empty asset graph hint missing: %q", respEmpty.Progress.Label)
	}
	if _, err := svc.BuildGraph("missing-project", "", "asset"); err == nil {
		t.Fatal("expected error for missing project")
	}
}

func TestBuildGraphIndicatorMode(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	std := &model.Standard{
		StandardMeta: model.StandardMeta{ID: "std-graph", Name: "图谱标准"},
		Text:         "图谱标准",
		Indicators: []model.Indicator{
			{ID: "ind-1", Clause: "1.1", Title: "指标一", Requirement: "要求一", Category: "安全计算环境"},
			{ID: "ind-2", Clause: "1.2", Title: "指标二", Requirement: "要求二", Category: "安全计算环境"},
			{ID: "ind-3", Clause: "2.1", Title: "指标三", Requirement: "要求三", Category: "安全管理中心"},
		},
	}
	if err := st.SaveStandard(std); err != nil {
		t.Fatal(err)
	}
	p := mustSaveProject(t, st, &model.Project{ID: "proj-ind", Name: "指标项目", StandardID: std.ID, StandardName: std.Name})
	if err := st.SaveRecord(&model.AssessmentRecord{
		ProjectID: p.ID, StandardID: std.ID, IndicatorID: "ind-1", IndicatorTitle: "指标一",
		Clause: "1.1", Conclusion: "符合", RiskLevel: "低", Analysis: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveRecord(&model.AssessmentRecord{
		ProjectID: p.ID, StandardID: std.ID, IndicatorID: "ind-2", IndicatorTitle: "指标二",
		Clause: "1.2", Conclusion: "部分符合", RiskLevel: "中", Analysis: "partial",
	}); err != nil {
		t.Fatal(err)
	}

	resp, err := svc.BuildGraph(p.ID, "", "indicator")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Mode != "indicator" || resp.StandardID != std.ID || resp.StandardName != std.Name || resp.Running {
		t.Fatalf("indicator response header wrong: %+v", resp)
	}
	if len(resp.Nodes) != 1+2+3 {
		t.Fatalf("nodes = %d, want 6", len(resp.Nodes))
	}
	if len(resp.Edges) != 2+3 {
		t.Fatalf("edges = %d, want 5", len(resp.Edges))
	}
	if n := findNode(resp, "project:"+p.ID); n == nil || n.Status != "partial" {
		t.Fatalf("partial project node status wrong: %+v", n)
	}
	if n := findNode(resp, "indicator:ind-1"); n == nil || n.Status != "符合" {
		t.Fatalf("ind-1 node wrong: %+v", n)
	}
	if n := findNode(resp, "indicator:ind-2"); n == nil || n.Status != "部分符合" {
		t.Fatalf("ind-2 node wrong: %+v", n)
	}
	if n := findNode(resp, "indicator:ind-3"); n == nil || n.Status != "未评估" {
		t.Fatalf("ind-3 node wrong: %+v", n)
	}
	c1 := findNode(resp, "category:安全计算环境")
	if c1 == nil || c1.Type != "category" || c1.Status != "已评估" {
		t.Fatalf("category 1 wrong: %+v", c1)
	}
	c2 := findNode(resp, "category:安全管理中心")
	if c2 == nil || c2.Status != "未评估" {
		t.Fatalf("category 2 wrong: %+v", c2)
	}
	if resp.Progress.TotalChecks != 3 || resp.Progress.CompletedChecks != 2 || resp.Progress.Percent != 66 {
		t.Fatalf("progress wrong: %+v", resp.Progress)
	}

	// Project without standard -> project node + hint.
	pNoStd := mustSaveProject(t, st, &model.Project{ID: "proj-nostd", Name: "无标准项目"})
	respNo, err := svc.BuildGraph(pNoStd.ID, "", "indicator")
	if err != nil {
		t.Fatal(err)
	}
	if len(respNo.Nodes) != 1 || respNo.Nodes[0].Type != "project" || len(respNo.Edges) != 0 {
		t.Fatalf("no-standard graph wrong: %+v", respNo)
	}
	if !strings.Contains(respNo.Progress.Label, "尚未绑定") {
		t.Fatalf("no-standard hint missing: %q", respNo.Progress.Label)
	}
}

func TestLiveSyncRunProgressInStatusLedgerAndGraph(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	p := mustSaveProject(t, st, &model.Project{ID: "proj-live", Name: "实时项目"})
	a := mustSaveAsset(t, st, &model.Asset{ProjectID: p.ID, Name: "live-01", Host: "10.9.0.1", Port: 22, OS: "linux"})
	checks := Catalog("linux")
	if len(checks) == 0 {
		t.Fatal("empty linux catalog")
	}
	now := time.Now()
	svc.setLive(&liveRun{
		runID:             "run-live-1",
		projectID:         p.ID,
		assetID:           a.ID,
		assetName:         a.Name,
		total:             len(checks),
		completed:         1,
		currentCheckID:    checks[0].ID,
		currentCheckTitle: checks[0].Title,
		startedAt:         now,
		updatedAt:         now,
	})
	defer svc.clearLive("run-live-1")

	prog := svc.ActiveStatus(p.ID)
	if !prog.Running || prog.CurrentAssetID != a.ID || prog.CurrentCheckID != checks[0].ID || prog.TotalChecks != len(checks) || prog.CompletedChecks != 1 {
		t.Fatalf("live ActiveStatus wrong: %+v", prog)
	}
	items, err := svc.ListLedger(p.ID)
	if err != nil || len(items) != 1 {
		t.Fatalf("ledger: %+v err=%v", items, err)
	}
	if it := items[0]; it.AssessmentStatus != "测评中" || !it.Running || it.CurrentCheck != checks[0].Title || it.LastRunID != "run-live-1" || it.Total != len(checks) || it.Completed != 1 {
		t.Fatalf("live ledger item wrong: %+v", it)
	}
	resp, err := svc.BuildGraph(p.ID, a.ID, "asset")
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Running || resp.ActiveNodeID != "check:"+checks[0].ID {
		t.Fatalf("live graph running/active wrong: running=%v active=%q", resp.Running, resp.ActiveNodeID)
	}
	if n := findNode(resp, "asset:"+a.ID); n == nil || n.Status != "测评中" || n.Meta["selected"] != true {
		t.Fatalf("live graph asset node wrong: %+v", n)
	}
	if n := findNode(resp, "check:"+checks[0].ID); n == nil || n.Status != "running" {
		t.Fatalf("live graph current check should be running: %+v", n)
	}

	svc.clearLive("run-live-1")
	items, _ = svc.ListLedger(p.ID)
	if len(items) != 1 || items[0].AssessmentStatus != "未测评" || items[0].Running {
		t.Fatalf("ledger should clear live state: %+v", items)
	}
	if stt := svc.ActiveStatus(p.ID); stt.Running {
		t.Fatalf("ActiveStatus should clear live state: %+v", stt)
	}
}

func TestRunAssetAssessmentCanceledContext(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	p := mustSaveProject(t, st, &model.Project{ID: "proj-cancel", Name: "取消项目"})
	a := mustSaveAsset(t, st, &model.Asset{
		ProjectID: p.ID, Name: "cancel-01", Host: "127.0.0.1", Port: closedLocalPort(t), OS: "linux",
		Username: "root", Password: "CancelSecret!",
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	run, err := svc.RunAssetAssessment(ctx, *a, []string{"linux_ssh_config"}, nil, "ai")
	if err != nil {
		t.Fatalf("RunAssetAssessment canceled returned error: %v", err)
	}
	if run == nil || run.Status != "canceled" || run.Conclusion != "测评异常" {
		t.Fatalf("expected canceled run: %+v", run)
	}
	if !strings.Contains(run.Error, "停止") {
		t.Errorf("canceled run error should mention 用户停止: %q", run.Error)
	}
	if stt := svc.ActiveStatus(p.ID); stt.Running {
		t.Fatalf("live state not cleared after cancel: %+v", stt)
	}
	items, _ := svc.ListLedger(p.ID)
	if len(items) != 1 || items[0].Running || items[0].AssessmentStatus != "测评异常" {
		t.Fatalf("ledger after canceled run wrong: %+v", items)
	}
}

func TestBuildStandardGraph(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	std := &model.Standard{
		StandardMeta: model.StandardMeta{ID: "std-only", Name: "标准图谱"},
		Text:         "标准图谱",
		Indicators: []model.Indicator{
			{ID: "ind-1", Clause: "1.1", Title: "指标一", Requirement: "要求一", Category: "安全计算环境"},
			{ID: "ind-2", Clause: "1.2", Title: "指标二", Requirement: "要求二", Category: "安全计算环境"},
			{ID: "ind-3", Clause: "2.1", Title: "指标三", Requirement: "要求三", Category: "安全管理中心"},
		},
	}
	if err := st.SaveStandard(std); err != nil {
		t.Fatal(err)
	}
	other := &model.Standard{
		StandardMeta: model.StandardMeta{ID: "std-other", Name: "其他标准"},
		Indicators: []model.Indicator{
			{ID: "ind-1", Clause: "1.1", Title: "其他指标一", Category: "其他"},
		},
	}
	if err := st.SaveStandard(other); err != nil {
		t.Fatal(err)
	}
	// Records across different projects for the bound standard apply to the
	// synthetic standard-only graph; other standards and empty conclusions do not.
	for _, rec := range []model.AssessmentRecord{
		{ProjectID: "p-a", StandardID: std.ID, IndicatorID: "ind-1", Conclusion: "符合"},
		{ProjectID: "p-b", StandardID: std.ID, IndicatorID: "ind-2", Conclusion: "部分符合"},
		{ProjectID: "p-a", StandardID: other.ID, IndicatorID: "ind-3", Conclusion: "不符合"},
		{ProjectID: "p-a", StandardID: std.ID, IndicatorID: "ind-3", Conclusion: ""},
	} {
		r := rec
		if err := st.SaveRecord(&r); err != nil {
			t.Fatal(err)
		}
	}

	resp, err := svc.BuildStandardGraph(std.ID, "会话标准")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Mode != "indicator" || resp.ProjectID != "" || resp.ProjectName != "会话标准" || resp.StandardID != std.ID || resp.StandardName != std.Name {
		t.Fatalf("standard graph header wrong: %+v", resp)
	}
	root := findNode(resp, "project:standard")
	if root == nil || root.Type != "project" || root.Label != "会话标准" {
		t.Fatalf("synthetic project node wrong: %+v", root)
	}
	if n := findNode(resp, "indicator:ind-1"); n == nil || n.Status != "符合" {
		t.Fatalf("ind-1 should be evaluated from any project: %+v", n)
	}
	if n := findNode(resp, "indicator:ind-2"); n == nil || n.Status != "部分符合" {
		t.Fatalf("ind-2 should be evaluated from any project: %+v", n)
	}
	if n := findNode(resp, "indicator:ind-3"); n == nil || n.Status != "未评估" {
		t.Fatalf("ind-3 should ignore other-standard/empty records: %+v", n)
	}
	if resp.Progress.TotalChecks != 3 || resp.Progress.CompletedChecks != 2 {
		t.Fatalf("progress wrong: %+v", resp.Progress)
	}
	// Default title falls back to the standard name.
	respDefault, err := svc.BuildStandardGraph(std.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if respDefault.ProjectName != std.Name {
		t.Fatalf("default title = %q, want %q", respDefault.ProjectName, std.Name)
	}
	if _, err := svc.BuildStandardGraph("", "x"); err == nil {
		t.Fatal("empty standard id should error")
	}
	if _, err := svc.BuildStandardGraph("missing-standard", "x"); err == nil {
		t.Fatal("missing standard should error")
	}
}

func TestWindowsTestConnectionTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	svc, _, _ := newTestSvc(t)
	msg, latency, err := svc.TestConnection(model.Asset{Host: "127.0.0.1", Port: port, OS: "windows"})
	if err != nil || !strings.Contains(msg, "RDP") || latency < 0 {
		t.Fatalf("windows connection test failed: msg=%q lat=%v err=%v", msg, latency, err)
	}
}

func TestRunWindowsCollector(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	p := mustSaveProject(t, st, &model.Project{ID: "proj-win-collector", Name: "Windows采集"})
	a := mustSaveAsset(t, st, &model.Asset{
		ID: "asset-win-collector", ProjectID: p.ID, Name: "win-01", Host: "192.168.10.5", Port: 3389,
		OS: "windows", Username: "admin", Password: "WinSecret!", Enabled: true,
	})
	run, err := svc.RunWindowsCollector(*a, WindowsCollectorResult{
		Format: windowsCollectorFormat, Version: 1,
		Checks: map[string]string{
			"win_os_info":           "Caption : Microsoft Windows Server 2022\nVersion : 10.0.20348\n",
			"win_password_policy":   "Minimum password length: 12\nMaximum password age (days): 90\nPassword history length: 5\n",
			"win_firewall":          "Name Enabled\n---- -------\nDomain True\nPrivate True\nPublic True\n",
			"win_hotfix":            "HotFixID InstalledOn\n-------- -----------\nKB5034441 1/10/2025\n",
			"win_local_admins":      "HOST\\Administrator\nHOST\\ops\n",
			"win_account_lockout":   "Lockout threshold: 5\nLockout duration (minutes): 30\nLockout observation window (minutes): 30\n",
			"win_accounts_guest":    "USER|Administrator|True|True|S-1-5-21-1-500\nUSER|Guest|False|True|S-1-5-21-1-501\n",
			"win_uac":               "EnableLUA : 1\nConsentPromptBehaviorAdmin : 2\nPromptOnSecureDesktop : 1\n",
			"win_remote_desktop":    "fDenyTSConnections=0\nUserAuthentication=1\nMinEncryptionLevel=3\nSecurityLayer=2\nPortNumber=3389\n",
			"win_smb_config":        "EnableSMB1Protocol=False\nRequireSecuritySignature=True\nEnableInsecureGuestLogons=False\n",
			"win_audit_policy":      "\"Logon\",\"Logon\",\"Success and Failure\"\n\"Object Access\",\"File System\",\"Success and Failure\"\n",
			"win_event_log":         "LOG|Security|True|104857600|Circular\nLOG|System|True|33554432|Circular\nLOG|Application|True|33554432|Circular\n",
			"win_defender":          "DEFENDER|AntivirusEnabled=True|RealTimeProtectionEnabled=True|SignatureAge=1\n",
			"win_services_risky":    "",
			"win_shares":            "SHARE|IPC$|\\\\?\\pipe\\ipc|Remote IPC\n",
			"win_secure_boot":       "SecureBoot=True\nTpmPresent=True|TpmReady=True\n",
			"win_bitlocker":         "VOL|C:|On|100\n",
			"win_backup_shadow":     "FEATURE|Windows-Server-Backup|Installed\n",
			"win_residual_info":     "NoLMHash=1\nClearPageFileAtShutdown=1\nCrashDumpEnabled=0\n",
			"win_database_services": "",
			"win_web_middleware":    "",
		},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "done" || run.Trigger != "local_collector" || run.Total != len(windowsCheckSpecs()) || run.Completed != run.Total || run.Errors != 0 {
		t.Fatalf("collector run wrong: %+v", run)
	}
	if run.EvidenceDocID == "" {
		t.Fatalf("collector run created no evidence doc")
	}
	items, _ := svc.ListLedger(p.ID)
	if len(items) != 1 || items[0].AssessmentStatus != "符合" || items[0].LastError != "" || items[0].LastRunID != run.ID {
		t.Fatalf("ledger after collector import wrong: %+v", items)
	}
	if _, err := svc.RunWindowsCollector(*a, WindowsCollectorResult{Format: "bad", Checks: map[string]string{"win_os_info": "x"}}, ""); err == nil {
		t.Fatalf("invalid collector format should fail")
	}
	partial, err := svc.RunWindowsCollector(*a, WindowsCollectorResult{
		Format: windowsCollectorFormat,
		Checks: map[string]string{"win_os_info": "Caption : Windows\n"},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if partial.Errors != len(windowsCheckSpecs())-1 || partial.Status != "done" {
		t.Fatalf("partial collector run wrong: %+v", partial)
	}
}

func TestRunAssetAssessmentWindowsUsesLocalCollector(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	p := mustSaveProject(t, st, &model.Project{ID: "proj-win-run", Name: "Windows"})
	a := mustSaveAsset(t, st, &model.Asset{ID: "asset-win-run", ProjectID: p.ID, Name: "win-01", Host: "192.168.10.5", Port: 3389, OS: "windows", Enabled: true})
	_, err := svc.RunAssetAssessment(context.Background(), *a, nil, nil, "manual")
	if err == nil || !strings.Contains(err.Error(), "本地采集") {
		t.Fatalf("windows ssh assessment should be rejected in favor of local collector: %v", err)
	}
}
