package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"data-security-assessor/internal/asset"
	"data-security-assessor/internal/auth"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/report"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/store"
)

func decodeJSONResponse(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode response: %v body=%s", err, raw)
	}
	return out
}

func TestDataIsolationAndProjectSharing(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st, auth: auth.New(st), asset: asset.New(st, retrieval.New(st)), report: report.NewService(st), mux: http.NewServeMux()}
	s.routes()
	code, raw, res := authRequest(t, s, "POST", "/api/auth/setup", map[string]any{
		"username": "admin", "password": "Password1", "confirm_password": "Password1", "accepted_disclaimer": true,
	}, "", "")
	if code != http.StatusOK {
		t.Fatalf("setup: %d %s", code, raw)
	}
	adminToken := sessionTokenFromResponse(t, res)
	for _, name := range []string{"alice", "bob"} {
		code, raw, _ := authRequest(t, s, "POST", "/api/users", map[string]any{
			"username": name, "password": "Password1", "role": "user",
		}, adminToken, "")
		if code != http.StatusOK {
			t.Fatalf("create %s: %d %s", name, code, raw)
		}
	}
	login := func(name string) string {
		code, raw, res := authRequest(t, s, "POST", "/api/auth/login", map[string]any{
			"username": name, "password": "Password1", "accepted_disclaimer": true,
		}, "", "")
		if code != http.StatusOK {
			t.Fatalf("login %s: %d %s", name, code, raw)
		}
		return sessionTokenFromResponse(t, res)
	}
	alice := login("alice")
	bob := login("bob")

	// Alice creates a project, asset, project evidence, record, report and session.
	code, raw, _ = authRequest(t, s, "POST", "/api/projects", map[string]any{"name": "Alice 项目"}, alice, "")
	if code != http.StatusOK {
		t.Fatalf("alice create project: %d %s", code, raw)
	}
	aliceProject := decodeJSONResponse(t, raw)["project"].(map[string]any)
	alicePID := aliceProject["id"].(string)
	if aliceProject["owner_id"] != "alice" {
		t.Fatalf("project owner_id = %v", aliceProject["owner_id"])
	}

	code, raw, _ = authRequest(t, s, "POST", "/api/assets", map[string]any{
		"project_id": alicePID, "name": "Alice 主机", "host": "10.0.0.10",
	}, alice, "")
	if code != http.StatusOK {
		t.Fatalf("alice create asset: %d %s", code, raw)
	}
	now := aliceProject["created_at"]
	_ = now
	doc := &model.EvidenceDoc{
		EvidenceMeta: model.EvidenceMeta{
			ID: "doc-alice-1", OwnerID: "alice", ProjectID: alicePID,
			Name: "alice-doc", Filename: "alice.txt", Type: "txt", Source: "project",
		},
		Text: "alice evidence",
	}
	if err := st.SaveEvidence(doc); err != nil {
		t.Fatal(err)
	}
	rec := &model.AssessmentRecord{
		ID: "rec-alice-project", OwnerID: "alice", ProjectID: alicePID,
		StandardID: "std-x", StandardName: "标准", IndicatorID: "ind-1", Clause: "1", IndicatorTitle: "指标",
		Conclusion: "符合", Analysis: "ok",
	}
	if err := st.SaveRecord(rec); err != nil {
		t.Fatal(err)
	}
	standalone := &model.AssessmentRecord{
		ID: "rec-alice-standalone", OwnerID: "alice", StandardID: "std-x", StandardName: "标准",
		IndicatorID: "ind-2", Clause: "2", IndicatorTitle: "指标2", Conclusion: "符合", Analysis: "ok",
	}
	if err := st.SaveRecord(standalone); err != nil {
		t.Fatal(err)
	}
	rpt := &model.Report{
		ID: "rpt-alice-project", OwnerID: "alice", ProjectID: alicePID, Title: "Alice 报告",
		StandardID: "std-x", TemplateID: "builtin-report-standard", TemplateName: "完整版", Content: "# 报告",
	}
	if err := st.SaveReport(rpt); err != nil {
		t.Fatal(err)
	}
	code, raw, _ = authRequest(t, s, "POST", "/api/sessions", map[string]any{"project_id": alicePID, "title": "alice chat"}, alice, "")
	if code != http.StatusOK {
		t.Fatalf("alice create session: %d %s", code, raw)
	}
	aliceSess := decodeJSONResponse(t, raw)["session"].(map[string]any)
	aliceSessionID := aliceSess["id"].(string)
	if aliceSess["owner_id"] != "alice" {
		t.Fatalf("session owner_id = %v", aliceSess["owner_id"])
	}

	// Bob is isolated from all of Alice's data.
	assertEmptyList := func(token, path, key string) {
		t.Helper()
		code, raw, _ := authRequest(t, s, "GET", path, nil, token, "")
		if code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, code, raw)
		}
		data := decodeJSONResponse(t, raw)
		if items, ok := data[key].([]any); !ok || len(items) != 0 {
			t.Fatalf("GET %s expected empty %s for isolated user, got %s", path, key, raw)
		}
	}
	assertEmptyList(bob, "/api/projects", "projects")
	assertEmptyList(bob, "/api/assets", "assets")
	assertEmptyList(bob, "/api/evidence", "documents")
	assertEmptyList(bob, "/api/records", "records")
	assertEmptyList(bob, "/api/reports", "reports")
	assertEmptyList(bob, "/api/sessions", "sessions")
	for _, path := range []string{
		"/api/projects/" + alicePID,
		"/api/records/" + rec.ID,
		"/api/reports/" + rpt.ID,
		"/api/evidence/" + doc.ID,
		"/api/sessions/" + aliceSessionID,
	} {
		if code, raw, _ := authRequest(t, s, "GET", path, nil, bob, ""); code != http.StatusNotFound {
			t.Fatalf("bob GET %s expected 404, got %d %s", path, code, raw)
		}
	}
	// Bob cannot attach a session to Alice's project or mutate/delete Alice's project.
	if code, _, _ := authRequest(t, s, "POST", "/api/sessions", map[string]any{"project_id": alicePID}, bob, ""); code != http.StatusBadRequest {
		t.Fatalf("bob create session on alice project code = %d", code)
	}
	if code, _, _ := authRequest(t, s, "DELETE", "/api/projects/"+alicePID, nil, bob, ""); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("bob delete alice project code = %d", code)
	}
	if code, _, _ := authRequest(t, s, "PUT", "/api/projects/"+alicePID+"/share", map[string]any{"usernames": []string{"bob"}}, bob, ""); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("bob share alice project code = %d", code)
	}

	// Admin can see all data.
	code, raw, _ = authRequest(t, s, "GET", "/api/projects", nil, adminToken, "")
	if code != http.StatusOK || !strings.Contains(string(raw), alicePID) {
		t.Fatalf("admin should see alice project: %d %s", code, raw)
	}
	if code, _, _ := authRequest(t, s, "GET", "/api/records/"+standalone.ID, nil, adminToken, ""); code != http.StatusOK {
		t.Fatalf("admin should see standalone record: %d", code)
	}
	// Bob does not see Alice's standalone record.
	if code, _, _ := authRequest(t, s, "GET", "/api/records/"+standalone.ID, nil, bob, ""); code != http.StatusNotFound {
		t.Fatalf("bob standalone record code = %d", code)
	}

	// Alice sees share candidates including Bob but not herself.
	code, raw, _ = authRequest(t, s, "GET", "/api/projects/share-candidates", nil, alice, "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"bob"`) || strings.Contains(string(raw), `"alice"`) {
		t.Fatalf("share candidates: %d %s", code, raw)
	}
	// Alice shares the project with Bob.
	code, raw, _ = authRequest(t, s, "PUT", "/api/projects/"+alicePID+"/share", map[string]any{"usernames": []string{"bob"}}, alice, "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"shared_with":["bob"]`) {
		t.Fatalf("share project: %d %s", code, raw)
	}
	// Bob now sees the shared project and its project-scoped data.
	code, raw, _ = authRequest(t, s, "GET", "/api/projects", nil, bob, "")
	if code != http.StatusOK || !strings.Contains(string(raw), alicePID) || !strings.Contains(string(raw), `"shared_with":["bob"]`) {
		t.Fatalf("bob should see shared project: %d %s", code, raw)
	}
	for _, path := range []string{
		"/api/assets", "/api/evidence", "/api/records", "/api/reports",
	} {
		code, raw, _ := authRequest(t, s, "GET", path, nil, bob, "")
		if code != http.StatusOK || len(raw) == 0 {
			t.Fatalf("bob GET %s after share: %d", path, code)
		}
	}
	for _, path := range []string{
		"/api/projects/" + alicePID,
		"/api/records/" + rec.ID,
		"/api/reports/" + rpt.ID,
		"/api/evidence/" + doc.ID,
		"/api/records/" + standalone.ID,
		"/api/sessions/" + aliceSessionID,
	} {
		code, raw, _ := authRequest(t, s, "GET", path, nil, bob, "")
		if strings.HasSuffix(path, standalone.ID) || strings.HasSuffix(path, aliceSessionID) {
			if code != http.StatusNotFound {
				t.Fatalf("bob should not access private %s after project share: %d %s", path, code, raw)
			}
			continue
		}
		if code != http.StatusOK {
			t.Fatalf("bob GET %s after share expected 200, got %d %s", path, code, raw)
		}
	}
	// Bob can create his own session bound to the shared project, but not delete the project.
	code, raw, _ = authRequest(t, s, "POST", "/api/sessions", map[string]any{"project_id": alicePID, "title": "bob collab"}, bob, "")
	if code != http.StatusOK {
		t.Fatalf("bob session on shared project: %d %s", code, raw)
	}
	if code, _, _ := authRequest(t, s, "DELETE", "/api/projects/"+alicePID, nil, bob, ""); code != http.StatusForbidden {
		t.Fatalf("bob delete shared project code = %d", code)
	}
	if code, _, _ := authRequest(t, s, "PUT", "/api/projects/"+alicePID+"/share", map[string]any{"usernames": []string{}}, bob, ""); code != http.StatusForbidden {
		t.Fatalf("bob share shared project code = %d", code)
	}
	// Shared-project records are visible in list queries too.
	code, raw, _ = authRequest(t, s, "GET", "/api/records", nil, bob, "")
	if code != http.StatusOK || !strings.Contains(string(raw), rec.ID) || strings.Contains(string(raw), standalone.ID) {
		t.Fatalf("bob records after share: %d %s", code, raw)
	}
	// Unshare removes access again.
	if code, raw, _ := authRequest(t, s, "PUT", "/api/projects/"+alicePID+"/share", map[string]any{"usernames": []string{}}, alice, ""); code != http.StatusOK {
		t.Fatalf("unshare: %d %s", code, raw)
	}
	if code, _, _ := authRequest(t, s, "GET", "/api/projects/"+alicePID, nil, bob, ""); code != http.StatusNotFound {
		t.Fatalf("bob after unshare code = %d", code)
	}

	// Legacy (owner-less) project data is visible to admin only until shared.
	legacy := &model.Project{ID: "proj-legacy", Name: "历史项目", OwnerID: ""}
	if err := st.SaveProject(legacy); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := authRequest(t, s, "GET", "/api/projects/proj-legacy", nil, adminToken, ""); code != http.StatusOK {
		t.Fatalf("admin legacy project code = %d", code)
	}
	if code, _, _ := authRequest(t, s, "GET", "/api/projects/proj-legacy", nil, alice, ""); code != http.StatusNotFound {
		t.Fatalf("alice legacy project code = %d", code)
	}
	if code, raw, _ := authRequest(t, s, "PUT", "/api/projects/proj-legacy/share", map[string]any{"usernames": []string{"alice"}}, adminToken, ""); code != http.StatusOK || !strings.Contains(string(raw), `"owner_id":"admin"`) {
		t.Fatalf("admin share legacy project: %d %s", code, raw)
	}
	if code, _, _ := authRequest(t, s, "GET", "/api/projects/proj-legacy", nil, alice, ""); code != http.StatusOK {
		t.Fatalf("alice shared legacy project code = %d", code)
	}
}
