package agent

import (
	"testing"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

func TestAgentDataScope(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := New(st, nil, nil, nil, nil, nil, nil, nil)
	m.SetAdminResolver(func(owner string) bool { return owner == "admin" })

	alice := &model.Project{ID: "p-alice", OwnerID: "alice", Name: "Alice"}
	bob := &model.Project{ID: "p-bob", OwnerID: "bob", Name: "Bob"}
	if err := st.SaveProject(alice); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveProject(bob); err != nil {
		t.Fatal(err)
	}
	docAlice := &model.EvidenceDoc{EvidenceMeta: model.EvidenceMeta{ID: "d-a", OwnerID: "alice", ProjectID: "p-alice", Name: "a"}}
	docBob := &model.EvidenceDoc{EvidenceMeta: model.EvidenceMeta{ID: "d-b", OwnerID: "bob", ProjectID: "p-bob", Name: "b"}}
	docStandalone := &model.EvidenceDoc{EvidenceMeta: model.EvidenceMeta{ID: "d-a2", OwnerID: "alice", Name: "a2"}}
	for _, d := range []*model.EvidenceDoc{docAlice, docBob, docStandalone} {
		if err := st.SaveEvidence(d); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(m.accessibleProjects("alice")); got != 1 {
		t.Fatalf("alice accessible projects = %d", got)
	}
	if m.canAccessProject("bob", "p-alice") || !m.canAccessProject("alice", "p-alice") {
		t.Fatal("project access mismatch")
	}
	if m.canAccessEvidence("bob", &docAlice.EvidenceMeta) || !m.canAccessEvidence("alice", &docAlice.EvidenceMeta) {
		t.Fatal("project evidence access mismatch")
	}
	if m.canAccessEvidence("bob", &docStandalone.EvidenceMeta) || !m.canAccessEvidence("alice", &docStandalone.EvidenceMeta) {
		t.Fatal("standalone evidence access mismatch")
	}
	if !m.canAccessEvidence("admin", &docBob.EvidenceMeta) || len(m.accessibleProjects("admin")) != 2 {
		t.Fatal("admin should see all")
	}
	ids := m.scopeEvidenceIDs("alice", nil, "")
	if len(ids) != 2 || ids[0] == "d-b" || ids[1] == "d-b" {
		t.Fatalf("scoped evidence ids = %v", ids)
	}
	// Empty scope must never turn into an implicit match-all selector.
	if got := m.scopeEvidenceIDs("nobody", nil, ""); len(got) != 1 || got[0] != "__no_accessible_evidence__" {
		t.Fatalf("empty scope ids = %v", got)
	}
	// Sharing a project exposes its project evidence but not standalone evidence.
	alice.SharedWith = []string{"bob"}
	if err := st.SaveProject(alice); err != nil {
		t.Fatal(err)
	}
	if !m.canAccessProject("bob", "p-alice") || !m.canAccessEvidence("bob", &docAlice.EvidenceMeta) {
		t.Fatal("shared project should be accessible")
	}
	if m.canAccessEvidence("bob", &docStandalone.EvidenceMeta) {
		t.Fatal("standalone evidence must stay private")
	}
}
