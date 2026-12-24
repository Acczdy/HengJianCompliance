package api

import (
	"net/http"
	"sort"
	"time"

	"data-security-assessor/internal/model"
)

type dashboardProject struct {
	ID                  string         `json:"id"`
	Name                string         `json:"name"`
	StandardName        string         `json:"standard_name,omitempty"`
	RecordCount         int            `json:"record_count"`
	AssetCount          int            `json:"asset_count"`
	EvidenceCount       int            `json:"evidence_count"`
	RecordsByConclusion map[string]int `json:"records_by_conclusion"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

type dashboardReport struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	ProjectName string    `json:"project_name,omitempty"`
	RecordCount int       `json:"record_count"`
	CreatedAt   time.Time `json:"created_at"`
}

type dashboardActivity struct {
	Date           string `json:"date"`
	ToolCalls      int    `json:"tool_calls"`
	SanitizeEvents int    `json:"sanitize_events"`
	SanitizeItems  int    `json:"sanitize_items"`
	RemoteChecks   int    `json:"remote_checks"`
}

// handleDashboard aggregates the home dashboard from projects, assets, records,
// reports, materials and audit data.
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(r)
	projects := s.accessibleProjects(sc)
	standards, _ := s.store.ListStandards()
	allEvidence, _ := s.store.ListEvidence()
	evidence := make([]model.EvidenceMeta, 0, len(allEvidence))
	for i := range allEvidence {
		if s.evidenceVisible(&allEvidence[i], sc) {
			evidence = append(evidence, allEvidence[i])
		}
	}
	allRecords, _ := s.store.ListRecords()
	records := make([]model.AssessmentRecord, 0, len(allRecords))
	for i := range allRecords {
		if s.recordVisible(&allRecords[i], sc) {
			records = append(records, allRecords[i])
		}
	}
	allReports, _ := s.store.ListReports()
	reports := make([]model.Report, 0, len(allReports))
	for i := range allReports {
		if s.reportVisible(&allReports[i], sc) {
			reports = append(reports, allReports[i])
		}
	}
	allSessions, _ := s.store.ListSessions()
	sessions := make([]model.SessionMeta, 0, len(allSessions))
	for i := range allSessions {
		if s.sessionVisible(&allSessions[i], sc) {
			sessions = append(sessions, allSessions[i])
		}
	}
	allAssets, _ := s.store.ListAssets()
	assets := make([]model.Asset, 0, len(allAssets))
	for i := range allAssets {
		if s.assetVisible(&allAssets[i], sc) {
			assets = append(assets, allAssets[i])
		}
	}
	allRuns, _ := s.store.ListAssetRuns()
	runs := make([]model.AssetCheckRun, 0, len(allRuns))
	for i := range allRuns {
		if s.runVisible(&allRuns[i], sc) {
			runs = append(runs, allRuns[i])
		}
	}
	mcpStatus := s.mcp.Status()
	mcpRunning := 0
	for _, m := range mcpStatus {
		if m.Running {
			mcpRunning++
		}
	}
	indicators := 0
	for _, st := range standards {
		indicators += st.IndicatorCount
	}

	recordsByConclusion := map[string]int{"符合": 0, "部分符合": 0, "不符合": 0, "不适用": 0}
	recordsByRisk := map[string]int{"高": 0, "中": 0, "低": 0}
	for _, rec := range records {
		if rec.Conclusion != "" {
			recordsByConclusion[rec.Conclusion]++
		}
		if rec.RiskLevel != "" {
			recordsByRisk[rec.RiskLevel]++
		}
	}
	evidenceBySource := map[string]int{}
	for _, d := range evidence {
		src := d.Source
		if src == "" {
			src = "material_library"
		}
		evidenceBySource[src]++
	}
	assetStatuses := map[string]int{"未测评": 0, "测评中": 0, "符合": 0, "部分符合": 0, "不符合": 0, "测评异常": 0}
	assessed := 0
	if ledger, err := s.asset.ListLedger(""); err == nil {
		for _, it := range ledger {
			if !s.projectAccessible(it.ProjectID, sc) {
				continue
			}
			assetStatuses[it.AssessmentStatus]++
			if it.AssessmentStatus != "未测评" && it.AssessmentStatus != "测评中" {
				assessed++
			}
		}
	}

	sort.SliceStable(projects, func(i, j int) bool { return projects[i].UpdatedAt.After(projects[j].UpdatedAt) })
	projectRows := make([]dashboardProject, 0, 6)
	for _, p := range projects {
		if len(projectRows) >= 6 {
			break
		}
		meta := s.projectSummary(p, sc)
		projectRows = append(projectRows, dashboardProject{
			ID:                  p.ID,
			Name:                p.Name,
			StandardName:        p.StandardName,
			RecordCount:         meta.RecordCount,
			AssetCount:          meta.AssetCount,
			EvidenceCount:       meta.EvidenceCount,
			RecordsByConclusion: meta.RecordsByConclusion,
			UpdatedAt:           p.UpdatedAt,
		})
	}

	sort.SliceStable(reports, func(i, j int) bool { return reports[i].CreatedAt.After(reports[j].CreatedAt) })
	recentReports := make([]dashboardReport, 0, 5)
	for _, rpt := range reports {
		if len(recentReports) >= 5 {
			break
		}
		recentReports = append(recentReports, dashboardReport{
			ID: rpt.ID, Title: rpt.Title, ProjectName: rpt.ProjectName,
			RecordCount: rpt.RecordCount, CreatedAt: rpt.CreatedAt,
		})
	}

	auditEvents, _ := s.scopedAudit("", sc)
	recentAudit := make([]model.AuditEvent, 0, 8)
	for i := len(auditEvents) - 1; i >= 0 && len(recentAudit) < 8; i-- {
		recentAudit = append(recentAudit, auditEvents[i])
	}

	// Last 7 days of activity (oldest -> newest).
	now := time.Now()
	days := make([]string, 7)
	activityMap := map[string]*dashboardActivity{}
	for i := 6; i >= 0; i-- {
		d := now.AddDate(0, 0, -i).Format("2006-01-02")
		days[6-i] = d
		activityMap[d] = &dashboardActivity{Date: d[5:]}
	}
	for _, ev := range auditEvents {
		key := ev.Time.Local().Format("2006-01-02")
		row := activityMap[key]
		if row == nil {
			continue
		}
		switch ev.Type {
		case "tool_call":
			row.ToolCalls++
		case "sanitize":
			row.SanitizeEvents++
			row.SanitizeItems += ev.Items
		}
	}
	for _, run := range runs {
		key := run.StartedAt.Local().Format("2006-01-02")
		if row := activityMap[key]; row != nil {
			row.RemoteChecks++
		}
	}
	activity := make([]dashboardActivity, 0, len(days))
	for _, d := range days {
		activity = append(activity, *activityMap[d])
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"overview": map[string]int{
			"projects":        len(projects),
			"standards":       len(standards),
			"indicators":      indicators,
			"assets":          len(assets),
			"assets_assessed": assessed,
			"evidence_docs":   len(evidence),
			"records":         len(records),
			"reports":         len(reports),
			"sessions":        len(sessions),
			"skills":          len(s.skills.List()),
			"mcp_running":     mcpRunning,
		},
		"records_by_conclusion": recordsByConclusion,
		"records_by_risk":       recordsByRisk,
		"assets_by_status":      assetStatuses,
		"evidence_by_source":    evidenceBySource,
		"projects":              projectRows,
		"recent_reports":        recentReports,
		"recent_audit":          recentAudit,
		"activity":              activity,
	})
}
