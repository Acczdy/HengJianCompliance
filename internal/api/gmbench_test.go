package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"data-security-assessor/internal/auth"
)

func TestGMBenchInfoAndEmptyRuns(t *testing.T) {
	s, _ := newTestAPIServer(t)
	code, raw := doAPI(t, s, http.MethodGet, "/api/gm-bench/info", nil)
	if code != http.StatusOK {
		t.Fatalf("info code = %d body=%s", code, raw)
	}
	var info struct {
		Meta struct {
			Total      int `json:"total"`
			Categories []struct {
				Key   string `json:"key"`
				Count int    `json:"count"`
			} `json:"categories"`
		} `json:"meta"`
		Providers []any `json:"providers"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatal(err)
	}
	if info.Meta.Total != 300 || len(info.Meta.Categories) != 6 || len(info.Providers) != 0 {
		t.Fatalf("info wrong: %s", raw)
	}
	code, raw = doAPI(t, s, http.MethodGet, "/api/gm-bench/runs", nil)
	if code != http.StatusOK {
		t.Fatalf("runs code = %d body=%s", code, raw)
	}
	var runs struct {
		Runs []any `json:"runs"`
	}
	if err := json.Unmarshal(raw, &runs); err != nil {
		t.Fatal(err)
	}
	if runs.Runs == nil || len(runs.Runs) != 0 {
		t.Fatalf("runs should be empty array: %s", raw)
	}
	code, raw = doAPI(t, s, http.MethodPost, "/api/gm-bench/runs", map[string]any{
		"provider_id": "missing", "categories": []string{"C1"},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("start without provider code = %d body=%s", code, raw)
	}
}

func TestGMBenchPermissionMapping(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/gm-bench/info", nil)
	perms := requiredPermissions(req)
	if len(perms) != 1 || perms[0] != auth.PermBench {
		t.Fatalf("permissions = %v want [%s]", perms, auth.PermBench)
	}
}
