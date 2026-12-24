package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"data-security-assessor/internal/model"
)

func TestSessionGraphStandardOnlyFallback(t *testing.T) {
	s, st := newTestAPIServer(t)
	std := &model.Standard{
		StandardMeta: model.StandardMeta{ID: "std-session", Name: "会话标准"},
		Indicators: []model.Indicator{
			{ID: "ind-1", Clause: "1.1", Title: "指标一", Category: "安全计算环境"},
		},
	}
	if err := st.SaveStandard(std); err != nil {
		t.Fatal(err)
	}
	sess := &model.SessionMeta{ID: "sess-std", Title: "标准会话", StandardID: std.ID}
	if err := st.SaveSession(sess); err != nil {
		t.Fatal(err)
	}
	code, raw := doAPI(t, s, "GET", "/api/sessions/"+sess.ID+"/graph", nil)
	if code != http.StatusOK {
		t.Fatalf("standard-only graph code = %d body=%s", code, raw)
	}
	var resp model.GraphResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Mode != "indicator" || resp.ProjectID != "" || resp.ProjectName != sess.Title || resp.StandardID != std.ID || resp.StandardName != std.Name {
		t.Fatalf("standard-only graph response wrong: %+v", resp)
	}
	foundRoot := false
	for _, n := range resp.Nodes {
		if n.ID == "project:standard" {
			foundRoot = true
		}
	}
	if !foundRoot {
		t.Fatalf("project:standard node missing: %+v", resp.Nodes)
	}

	// Unbound session -> 400 with the contract message.
	unbound := &model.SessionMeta{ID: "sess-unbound", Title: "未绑定"}
	if err := st.SaveSession(unbound); err != nil {
		t.Fatal(err)
	}
	code, raw = doAPI(t, s, "GET", "/api/sessions/"+unbound.ID+"/graph", nil)
	if code != http.StatusBadRequest || !strings.Contains(string(raw), "会话未绑定项目或标准，无法加载图谱") {
		t.Fatalf("unbound graph code=%d body=%s", code, raw)
	}

	// Session pointing at a missing standard -> 404.
	missing := &model.SessionMeta{ID: "sess-missing", Title: "缺失标准", StandardID: "nope"}
	if err := st.SaveSession(missing); err != nil {
		t.Fatal(err)
	}
	code, _ = doAPI(t, s, "GET", "/api/sessions/"+missing.ID+"/graph", nil)
	if code != http.StatusNotFound {
		t.Fatalf("missing standard graph code = %d, want 404", code)
	}
}
