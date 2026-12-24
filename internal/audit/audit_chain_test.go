package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/sensitive"
)

func TestAuditHashChainVerificationAndTamper(t *testing.T) {
	st := newTestStore(t)
	svc := New(st)
	svc.RecordTool("list_evidence", "p1", "s1", 15*time.Millisecond, false)
	svc.RecordSanitize("llm_request", "p1", "s1", sensitive.Stats{Mobiles: 1, Samples: map[string][]string{sensitive.RuleMobile: {"13800138000 → 138****8000"}}})
	integ, err := svc.VerifyIntegrity()
	if err != nil {
		t.Fatal(err)
	}
	if !integ.Valid || integ.Hashed != 2 || integ.Legacy != 0 {
		t.Fatalf("integrity = %+v", integ)
	}
	// Tamper with a persisted event; verification must detect it.
	path := filepath.Join(st.Dir(), "audit_events.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var events []model.AuditEvent
	if err := json.Unmarshal(raw, &events); err != nil {
		t.Fatal(err)
	}
	events[0].Name = "tampered_tool"
	b, _ := json.MarshalIndent(events, "", "  ")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	integ2, err := svc.VerifyIntegrity()
	if err != nil {
		t.Fatal(err)
	}
	if integ2.Valid || integ2.BrokenAt == "" {
		t.Fatalf("tamper not detected: %+v", integ2)
	}
}

func TestAuditHashChainStartsWithLegacyEvents(t *testing.T) {
	st := newTestStore(t)
	// Simulate an audit log written before hash chaining existed.
	legacy := []model.AuditEvent{{ID: "evt-legacy", Type: "tool_call", Time: time.Now().Add(-time.Hour), Name: "old_tool", Status: "ok"}}
	b, _ := json.Marshal(legacy)
	if err := os.WriteFile(filepath.Join(st.Dir(), "audit_events.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	svc := New(st)
	if integ, err := svc.VerifyIntegrity(); err != nil || !integ.Valid || integ.Legacy != 1 || integ.Hashed != 0 {
		t.Fatalf("legacy integrity = %+v err=%v", integ, err)
	}
	svc.RecordTool("new_tool", "", "", time.Millisecond, false)
	integ, err := svc.VerifyIntegrity()
	if err != nil {
		t.Fatal(err)
	}
	if !integ.Valid || integ.Legacy != 1 || integ.Hashed != 1 {
		t.Fatalf("mixed integrity = %+v", integ)
	}
}
