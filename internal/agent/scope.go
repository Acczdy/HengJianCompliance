package agent

import (
	"strings"

	"data-security-assessor/internal/model"
)

// SetAdminResolver lets the host application tell the agent whether a session
// owner is an administrator. Without it, non-empty owners are treated as
// regular users for data scoping.
func (m *Manager) SetAdminResolver(fn func(owner string) bool) {
	m.mu.Lock()
	m.adminResolver = fn
	m.mu.Unlock()
}

func (m *Manager) ownerIsAdmin(owner string) bool {
	m.mu.Lock()
	fn := m.adminResolver
	m.mu.Unlock()
	return fn != nil && fn(owner)
}

func (m *Manager) fullDataAccess(owner string) bool {
	return strings.TrimSpace(owner) == "" || m.ownerIsAdmin(owner)
}

func containsOwner(list []string, owner string) bool {
	for _, v := range list {
		if v == owner {
			return true
		}
	}
	return false
}

func (m *Manager) canAccessProject(owner, projectID string) bool {
	if m.fullDataAccess(owner) {
		return true
	}
	p, err := m.store.GetProject(strings.TrimSpace(projectID))
	if err != nil {
		return false
	}
	return p.OwnerID == owner || containsOwner(p.SharedWith, owner)
}

func (m *Manager) accessibleProjects(owner string) []model.Project {
	list, err := m.store.ListProjects()
	if err != nil {
		return nil
	}
	if m.fullDataAccess(owner) {
		return list
	}
	out := make([]model.Project, 0, len(list))
	for i := range list {
		p := list[i]
		if p.OwnerID == owner || containsOwner(p.SharedWith, owner) {
			out = append(out, p)
		}
	}
	return out
}

func (m *Manager) canAccessEvidence(owner string, e *model.EvidenceMeta) bool {
	if e == nil {
		return false
	}
	if m.fullDataAccess(owner) {
		return true
	}
	if strings.TrimSpace(e.ProjectID) != "" {
		return m.canAccessProject(owner, e.ProjectID)
	}
	return e.OwnerID != "" && e.OwnerID == owner
}

func (m *Manager) canAccessRecord(owner string, rec *model.AssessmentRecord) bool {
	if rec == nil {
		return false
	}
	if m.fullDataAccess(owner) {
		return true
	}
	if strings.TrimSpace(rec.ProjectID) != "" {
		return m.canAccessProject(owner, rec.ProjectID)
	}
	return rec.OwnerID != "" && rec.OwnerID == owner
}

func (m *Manager) canAccessReport(owner string, rpt *model.Report) bool {
	if rpt == nil {
		return false
	}
	if m.fullDataAccess(owner) {
		return true
	}
	if strings.TrimSpace(rpt.ProjectID) != "" {
		return m.canAccessProject(owner, rpt.ProjectID)
	}
	return rpt.OwnerID != "" && rpt.OwnerID == owner
}

func (m *Manager) canAccessTemplate(owner string, tpl *model.ReportTemplate) bool {
	if tpl == nil {
		return false
	}
	if tpl.Builtin || m.fullDataAccess(owner) {
		return true
	}
	return tpl.OwnerID != "" && tpl.OwnerID == owner
}

func (m *Manager) allowedEvidenceIDs(owner string) map[string]bool {
	out := map[string]bool{}
	docs, err := m.store.ListEvidence()
	if err != nil {
		return out
	}
	for i := range docs {
		if m.canAccessEvidence(owner, &docs[i]) {
			out[docs[i].ID] = true
		}
	}
	return out
}

func (m *Manager) scopeEvidenceIDs(owner string, input []string, projectID string) []string {
	if m.fullDataAccess(owner) {
		return input
	}
	allowed := m.allowedEvidenceIDs(owner)
	base := input
	if len(base) == 0 && strings.TrimSpace(projectID) != "" {
		if p, err := m.store.GetProject(projectID); err == nil {
			base = p.DocIDs
		}
	}
	if len(base) == 0 {
		base = make([]string, 0, len(allowed))
		for id := range allowed {
			base = append(base, id)
		}
	}
	out := make([]string, 0, len(base))
	seen := map[string]bool{}
	for _, id := range base {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] || !allowed[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return []string{"__no_accessible_evidence__"}
	}
	return out
}
