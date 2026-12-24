package api

import (
	"net/http"
	"strings"

	"data-security-assessor/internal/auth"
	"data-security-assessor/internal/model"
)

// dataScope describes the current request's data visibility. Bypass is used
// only when authentication is not wired (unit tests / single-user embedding).
type dataScope struct {
	User   string
	Admin  bool
	Bypass bool
}

func (s *Server) scope(r *http.Request) dataScope {
	if s.auth == nil {
		return dataScope{Bypass: true}
	}
	sess, ok := authSessionFromContext(r.Context())
	if !ok {
		return dataScope{}
	}
	return dataScope{User: sess.Username, Admin: sess.Role == auth.RoleAdmin}
}

func (sc dataScope) ownerVisible(owner string) bool {
	if sc.Bypass || sc.Admin {
		return true
	}
	return owner != "" && owner == sc.User
}

func (s *Server) projectVisible(p *model.Project, sc dataScope) bool {
	if p == nil {
		return false
	}
	if sc.Bypass || sc.Admin {
		return true
	}
	if p.OwnerID != "" && p.OwnerID == sc.User {
		return true
	}
	for _, u := range p.SharedWith {
		if u == sc.User {
			return true
		}
	}
	return false
}

func (s *Server) canManageProject(p *model.Project, sc dataScope) bool {
	if p == nil {
		return false
	}
	if sc.Bypass || sc.Admin {
		return true
	}
	return p.OwnerID != "" && p.OwnerID == sc.User
}

func (s *Server) projectAccessible(id string, sc dataScope) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	p, err := s.store.GetProject(id)
	if err != nil {
		return false
	}
	return s.projectVisible(p, sc)
}

func (s *Server) accessibleProjects(sc dataScope) []model.Project {
	list, err := s.store.ListProjects()
	if err != nil {
		return nil
	}
	if sc.Bypass || sc.Admin {
		return list
	}
	out := make([]model.Project, 0, len(list))
	for i := range list {
		if s.projectVisible(&list[i], sc) {
			out = append(out, list[i])
		}
	}
	return out
}

func (s *Server) evidenceVisible(e *model.EvidenceMeta, sc dataScope) bool {
	if e == nil {
		return false
	}
	if sc.Bypass || sc.Admin {
		return true
	}
	if strings.TrimSpace(e.ProjectID) != "" {
		return s.projectAccessible(e.ProjectID, sc)
	}
	return e.OwnerID != "" && e.OwnerID == sc.User
}

func (s *Server) recordVisible(rec *model.AssessmentRecord, sc dataScope) bool {
	if rec == nil {
		return false
	}
	if sc.Bypass || sc.Admin {
		return true
	}
	if strings.TrimSpace(rec.ProjectID) != "" {
		return s.projectAccessible(rec.ProjectID, sc)
	}
	return rec.OwnerID != "" && rec.OwnerID == sc.User
}

func (s *Server) sessionVisible(meta *model.SessionMeta, sc dataScope) bool {
	if meta == nil {
		return false
	}
	if sc.Bypass || sc.Admin {
		return true
	}
	return meta.OwnerID != "" && meta.OwnerID == sc.User
}

func (s *Server) reportVisible(rpt *model.Report, sc dataScope) bool {
	if rpt == nil {
		return false
	}
	if sc.Bypass || sc.Admin {
		return true
	}
	if strings.TrimSpace(rpt.ProjectID) != "" {
		return s.projectAccessible(rpt.ProjectID, sc)
	}
	return rpt.OwnerID != "" && rpt.OwnerID == sc.User
}

func (s *Server) templateVisible(tpl *model.ReportTemplate, sc dataScope) bool {
	if tpl == nil {
		return false
	}
	if tpl.Builtin || sc.Bypass || sc.Admin {
		return true
	}
	return tpl.OwnerID != "" && tpl.OwnerID == sc.User
}

func (s *Server) canUseTemplate(id string, sc dataScope) bool {
	tpl, err := s.store.GetReportTemplate(strings.TrimSpace(id))
	if err != nil {
		return false
	}
	return s.templateVisible(tpl, sc)
}

func (s *Server) assetVisible(a *model.Asset, sc dataScope) bool {
	if a == nil {
		return false
	}
	return s.projectAccessible(a.ProjectID, sc)
}

func (s *Server) runVisible(run *model.AssetCheckRun, sc dataScope) bool {
	if run == nil {
		return false
	}
	if sc.Bypass || sc.Admin {
		return true
	}
	if strings.TrimSpace(run.ProjectID) != "" {
		return s.projectAccessible(run.ProjectID, sc)
	}
	if a, err := s.store.GetAsset(run.AssetID); err == nil {
		return s.assetVisible(a, sc)
	}
	return false
}

func (s *Server) accessibleEvidenceIDs(sc dataScope) map[string]bool {
	out := map[string]bool{}
	docs, err := s.store.ListEvidence()
	if err != nil {
		return out
	}
	for i := range docs {
		if s.evidenceVisible(&docs[i], sc) {
			out[docs[i].ID] = true
		}
	}
	return out
}

func (s *Server) shareCandidates(sc dataScope) []string {
	if s.auth == nil {
		return []string{}
	}
	out := make([]string, 0)
	for _, u := range s.auth.ListUsers() {
		if u.Disabled {
			continue
		}
		if u.Username == sc.User {
			continue
		}
		out = append(out, u.Username)
	}
	return out
}

// scopeDocIDs restricts evidence IDs to documents visible to sc. Non-admin
// callers always receive a non-empty explicit selector so an empty slice is
// never interpreted as "all documents" by retrieval.
func (s *Server) scopeDocIDs(input []string, projectID string, sc dataScope) []string {
	if sc.Bypass || sc.Admin {
		return input
	}
	allowed := s.accessibleEvidenceIDs(sc)
	base := input
	if len(base) == 0 && strings.TrimSpace(projectID) != "" {
		if p, err := s.store.GetProject(projectID); err == nil {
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
