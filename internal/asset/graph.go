package asset

import (
	"fmt"
	"strings"
	"time"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/util"
)

func edgeID(source, target string) string { return source + "->" + target }

func hostSubtitle(host string, port int) string {
	if port <= 0 {
		port = 22
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// BuildGraph builds the dynamic assessment graph for a project in either
// "asset" mode (project -> assets -> checks) or "indicator" mode
// (project -> categories -> indicators).
func (s *Service) BuildGraph(projectID, assetID, mode string) (*model.GraphResponse, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, fmt.Errorf("project_id 不能为空")
	}
	project, err := s.store.GetProject(projectID)
	if err != nil {
		return nil, fmt.Errorf("未找到项目: %s", projectID)
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "indicator" {
		mode = "asset"
	}
	resp := &model.GraphResponse{
		Mode:         mode,
		ProjectID:    project.ID,
		ProjectName:  project.Name,
		StandardID:   project.StandardID,
		StandardName: project.StandardName,
		Nodes:        []model.GraphNode{},
		Edges:        []model.GraphEdge{},
		GeneratedAt:  time.Now(),
	}
	if mode == "indicator" {
		return s.buildIndicatorGraph(project, resp)
	}
	return s.buildAssetGraph(project, strings.TrimSpace(assetID), resp)
}

// BuildStandardGraph builds the indicator graph for a standard without a
// project binding, using a synthetic project node as the root.
func (s *Service) BuildStandardGraph(standardID, title string) (*model.GraphResponse, error) {
	standardID = strings.TrimSpace(standardID)
	if standardID == "" {
		return nil, fmt.Errorf("standard_id 不能为空")
	}
	standard, err := s.store.GetStandard(standardID)
	if err != nil {
		return nil, fmt.Errorf("未找到标准: %s", standardID)
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = standard.Name
	}
	project := &model.Project{ID: "", Name: title, StandardID: standard.ID, StandardName: standard.Name}
	resp := &model.GraphResponse{
		Mode:         "indicator",
		ProjectID:    "",
		ProjectName:  title,
		StandardID:   standard.ID,
		StandardName: standard.Name,
		Nodes:        []model.GraphNode{},
		Edges:        []model.GraphEdge{},
		GeneratedAt:  time.Now(),
	}
	return s.buildIndicatorGraph(project, resp)
}

func (s *Service) buildAssetGraph(project *model.Project, assetID string, resp *model.GraphResponse) (*model.GraphResponse, error) {
	prog := s.ActiveStatus(project.ID)
	prog.ProjectID = project.ID
	resp.Running = prog.Running

	projectNodeID := "project:" + project.ID
	items, err := s.ListLedger(project.ID)
	if err != nil {
		return nil, err
	}
	projectStatus := "idle"
	if prog.Running {
		projectStatus = "running"
	}
	assessedCount := 0
	if !prog.Running && len(items) > 0 {
		assessing := false
		for _, it := range items {
			switch it.AssessmentStatus {
			case statusPass, statusPartial, statusFail, statusAbnormal:
				assessedCount++
			case statusAssessing:
				assessing = true
			}
		}
		switch {
		case assessedCount == len(items):
			projectStatus = "done"
		case assessing:
			projectStatus = "running"
		case assessedCount > 0:
			projectStatus = "partial"
		}
	}
	resp.Nodes = append(resp.Nodes, model.GraphNode{
		ID:       projectNodeID,
		Type:     "project",
		Label:    project.Name,
		Subtitle: "测评项目",
		Status:   projectStatus,
		Group:    "project",
		Meta: map[string]any{
			"asset_count":    len(items),
			"assessed_count": assessedCount,
			"standard_name":  project.StandardName,
		},
	})

	if len(items) == 0 {
		prog.Label = "暂无服务器资产，请先在资产核查中添加资产后再开展远程核查"
		resp.Progress = prog
		return resp, nil
	}

	// Asset nodes and project -> asset edges.
	for _, it := range items {
		nodeID := "asset:" + it.ID
		status := it.AssessmentStatus
		if status == "" {
			status = statusUnassessed
		}
		resp.Nodes = append(resp.Nodes, model.GraphNode{
			ID:       nodeID,
			Type:     "asset",
			Label:    it.Name,
			Subtitle: hostSubtitle(it.Host, it.Port),
			Status:   status,
			Group:    "asset",
			AssetID:  it.ID,
			Progress: it.Progress,
			Meta: map[string]any{
				"os":                normalizeOS(it.OS),
				"environment":       it.Environment,
				"asset_type":        it.AssetType,
				"assessment_status": status,
				"last_run_id":       it.LastRunID,
			},
		})
		resp.Edges = append(resp.Edges, model.GraphEdge{
			ID:     edgeID(projectNodeID, nodeID),
			Source: projectNodeID,
			Target: nodeID,
			Kind:   "contains",
		})
	}

	// Choose the selected asset: explicit param, active job current asset,
	// asset with the latest run, otherwise the first asset.
	selectedIdx := -1
	if assetID != "" {
		for i := range items {
			if items[i].ID == assetID {
				selectedIdx = i
				break
			}
		}
		if selectedIdx < 0 {
			return nil, fmt.Errorf("项目内未找到资产: %s", assetID)
		}
	}
	if selectedIdx < 0 && prog.Running && prog.CurrentAssetID != "" {
		for i := range items {
			if items[i].ID == prog.CurrentAssetID {
				selectedIdx = i
				break
			}
		}
	}
	if selectedIdx < 0 {
		inProject := map[string]bool{}
		for _, it := range items {
			inProject[it.ID] = true
		}
		if runs, rerr := s.store.ListAssetRuns(); rerr == nil {
			for _, r := range runs {
				if r.ProjectID == project.ID && inProject[r.AssetID] {
					for i := range items {
						if items[i].ID == r.AssetID {
							selectedIdx = i
							break
						}
					}
					break
				}
			}
		}
	}
	if selectedIdx < 0 {
		selectedIdx = 0
	}
	selected := items[selectedIdx]
	selectedNodeID := "asset:" + selected.ID
	for i := range resp.Nodes {
		if resp.Nodes[i].ID == selectedNodeID {
			if resp.Nodes[i].Meta == nil {
				resp.Nodes[i].Meta = map[string]any{}
			}
			resp.Nodes[i].Meta["selected"] = true
		}
	}

	// Latest run for the selected asset.
	var latestRun *model.AssetCheckRun
	if runs, rerr := s.store.ListAssetRuns(); rerr == nil {
		for i := range runs {
			r := runs[i]
			if r.AssetID == selected.ID && (r.ProjectID == "" || r.ProjectID == project.ID) {
				rr := r
				latestRun = &rr
				break
			}
		}
	}
	resultMap := map[string]model.AssetCheckResult{}
	if latestRun != nil {
		for _, res := range latestRun.Results {
			resultMap[res.CheckID] = res
		}
	}
	isRunningAsset := prog.Running && prog.CurrentAssetID == selected.ID
	if isRunningAsset && (latestRun == nil || latestRun.Status != "running") {
		// The new run has not been persisted yet: show every catalog check as
		// pending except the current one, never stale results from an old run.
		resultMap = map[string]model.AssetCheckResult{}
	}

	checks := CatalogForAssetType(selected.AssetType, selected.OS, selected.DBType)
	seenChecks := map[string]bool{}
	activeCheckID := ""
	if isRunningAsset && prog.CurrentCheckID != "" {
		activeCheckID = "check:" + prog.CurrentCheckID
	}
	for _, def := range checks {
		seenChecks[def.ID] = true
		nodeID := "check:" + def.ID
		node := model.GraphNode{
			ID:       nodeID,
			Type:     "check",
			Label:    def.Title,
			Subtitle: def.Category,
			Group:    "check",
			AssetID:  selected.ID,
			CheckID:  def.ID,
			Meta: map[string]any{
				"category":      def.Category,
				"severity":      def.RiskLevel,
				"standard_hint": def.StandardHint,
				"description":   def.Description,
			},
		}
		if res, ok := resultMap[def.ID]; ok {
			node.Status = normalizeCheckStatus(res.Status)
			node.Meta["summary"] = res.Summary
			if res.DurationMs > 0 {
				node.Meta["duration_ms"] = res.DurationMs
			}
		} else {
			node.Status = "pending"
		}
		if isRunningAsset && def.ID == prog.CurrentCheckID {
			node.Status = "running"
			node.Meta["summary"] = "正在执行只读检查"
		}
		resp.Nodes = append(resp.Nodes, node)
		resp.Edges = append(resp.Edges, model.GraphEdge{
			ID:     edgeID(selectedNodeID, nodeID),
			Source: selectedNodeID,
			Target: nodeID,
			Kind:   "check",
		})
	}
	// Include any results that are not part of the current catalog.
	if latestRun != nil && (!isRunningAsset || latestRun.Status == "running") {
		for _, res := range latestRun.Results {
			if seenChecks[res.CheckID] {
				continue
			}
			nodeID := "check:" + res.CheckID
			label := res.Title
			if label == "" {
				label = res.CheckID
			}
			node := model.GraphNode{
				ID:       nodeID,
				Type:     "check",
				Label:    label,
				Subtitle: res.Category,
				Status:   normalizeCheckStatus(res.Status),
				Group:    "check",
				AssetID:  selected.ID,
				CheckID:  res.CheckID,
				Meta: map[string]any{
					"category": defOr(res.Category, "其他"),
					"severity": defOr(res.Severity, "info"),
					"summary":  res.Summary,
				},
			}
			resp.Nodes = append(resp.Nodes, node)
			resp.Edges = append(resp.Edges, model.GraphEdge{
				ID:     edgeID(selectedNodeID, nodeID),
				Source: selectedNodeID,
				Target: nodeID,
				Kind:   "check",
			})
		}
	}
	if activeCheckID != "" {
		found := false
		for _, n := range resp.Nodes {
			if n.ID == activeCheckID {
				found = true
				break
			}
		}
		if found {
			resp.ActiveNodeID = activeCheckID
		} else {
			activeCheckID = ""
		}
	}

	if prog.TotalAssets == 0 {
		prog.TotalAssets = len(items)
	}
	if !prog.Running {
		if prog.Label == "" {
			prog.Label = fmt.Sprintf("资产 %d 台；当前选中资产：%s（%s）", len(items), selected.Name, selected.AssessmentStatus)
		}
	}
	resp.Progress = prog
	resp.Running = prog.Running
	return resp, nil
}

func defOr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func (s *Service) buildIndicatorGraph(project *model.Project, resp *model.GraphResponse) (*model.GraphResponse, error) {
	projectNodeID := "project:" + project.ID
	if strings.TrimSpace(project.ID) == "" {
		projectNodeID = "project:standard"
	}
	stdID := strings.TrimSpace(project.StandardID)
	resp.Running = false
	if stdID == "" {
		resp.Nodes = append(resp.Nodes, model.GraphNode{
			ID:       projectNodeID,
			Type:     "project",
			Label:    project.Name,
			Subtitle: "测评项目",
			Status:   "idle",
			Group:    "project",
			Meta:     map[string]any{"indicator_count": 0, "evaluated_count": 0},
		})
		resp.Progress = model.AssessmentProgress{
			Running:   false,
			ProjectID: project.ID,
			Label:     "项目尚未绑定测评标准，请在项目设置中绑定标准后再查看指标图谱",
		}
		return resp, nil
	}
	standard, err := s.store.GetStandard(stdID)
	if err != nil {
		resp.Nodes = append(resp.Nodes, model.GraphNode{
			ID:       projectNodeID,
			Type:     "project",
			Label:    project.Name,
			Subtitle: "测评项目",
			Status:   "idle",
			Group:    "project",
			Meta:     map[string]any{"indicator_count": 0, "evaluated_count": 0, "standard_error": "bound standard not found"},
		})
		resp.Progress = model.AssessmentProgress{
			Running:   false,
			ProjectID: project.ID,
			Label:     "项目绑定的标准不存在，请重新选择测评标准",
		}
		return resp, nil
	}
	resp.StandardID = standard.ID
	resp.StandardName = standard.Name

	records, _ := s.store.ListRecords()
	recMap := map[string]model.AssessmentRecord{}
	for _, r := range records {
		if r.StandardID != standard.ID || strings.TrimSpace(r.Conclusion) == "" {
			continue
		}
		if project.ID == "" || r.ProjectID == project.ID {
			recMap[r.IndicatorID] = r
		}
	}
	total := len(standard.Indicators)
	evaluated := 0
	for _, ind := range standard.Indicators {
		if _, ok := recMap[ind.ID]; ok {
			evaluated++
		}
	}
	projectStatus := "idle"
	switch {
	case total > 0 && evaluated >= total:
		projectStatus = "done"
	case evaluated > 0:
		projectStatus = "partial"
	}
	resp.Nodes = append(resp.Nodes, model.GraphNode{
		ID:       projectNodeID,
		Type:     "project",
		Label:    project.Name,
		Subtitle: "测评项目",
		Status:   projectStatus,
		Group:    "project",
		Meta: map[string]any{
			"indicator_count": total,
			"evaluated_count": evaluated,
		},
	})
	prog := model.AssessmentProgress{
		Running:         false,
		ProjectID:       project.ID,
		TotalChecks:     total,
		CompletedChecks: evaluated,
		Percent:         progressPercent(evaluated, total),
		Label:           fmt.Sprintf("指标评估 %d/%d", evaluated, total),
	}
	if total == 0 {
		prog.Label = "项目绑定的标准尚未解析指标，请先在标准库中解析指标"
		resp.Progress = prog
		return resp, nil
	}

	type catState struct {
		id        string
		total     int
		evaluated int
		index     int
	}
	cats := map[string]*catState{}
	var catOrder []*catState
	catEdgeAdded := map[string]bool{}
	catNodeID := func(cat string) string { return "category:" + cat }

	for i, ind := range standard.Indicators {
		cat := strings.TrimSpace(ind.Category)
		if cat == "" {
			cat = "未分类"
		}
		st, ok := cats[cat]
		if !ok {
			st = &catState{id: catNodeID(cat), index: -1}
			cats[cat] = st
			catOrder = append(catOrder, st)
			node := model.GraphNode{
				ID:       st.id,
				Type:     "category",
				Label:    cat,
				Subtitle: "控制域 / 类别",
				Status:   "未评估",
				Group:    "category",
			}
			st.index = len(resp.Nodes)
			resp.Nodes = append(resp.Nodes, node)
			if !catEdgeAdded[st.id] {
				catEdgeAdded[st.id] = true
				resp.Edges = append(resp.Edges, model.GraphEdge{
					ID:     edgeID(projectNodeID, st.id),
					Source: projectNodeID,
					Target: st.id,
					Kind:   "contains",
				})
			}
		}
		st.total++
		status := "未评估"
		meta := map[string]any{
			"clause":   ind.Clause,
			"category": cat,
			"level":    ind.Level,
		}
		if req := strings.TrimSpace(ind.Requirement); req != "" {
			meta["requirement"] = util.TruncateRunes(req, 200)
		}
		if rec, ok := recMap[ind.ID]; ok {
			status = rec.Conclusion
			st.evaluated++
			meta["risk_level"] = rec.RiskLevel
			meta["record_id"] = rec.ID
			meta["analysis"] = util.TruncateRunes(strings.TrimSpace(rec.Analysis), 200)
		}
		indID := ind.ID
		if strings.TrimSpace(indID) == "" {
			indID = fmt.Sprintf("idx-%d", i)
		}
		nodeID := "indicator:" + indID
		label := strings.TrimSpace(ind.Title)
		if label == "" {
			label = valueOr(ind.Clause, indID)
		}
		resp.Nodes = append(resp.Nodes, model.GraphNode{
			ID:       nodeID,
			Type:     "indicator",
			Label:    label,
			Subtitle: ind.Clause,
			Status:   status,
			Group:    cat,
			Meta:     meta,
		})
		resp.Edges = append(resp.Edges, model.GraphEdge{
			ID:     edgeID(st.id, nodeID),
			Source: st.id,
			Target: nodeID,
			Kind:   "contains",
		})
	}
	for _, st := range catOrder {
		node := &resp.Nodes[st.index]
		node.Status = "未评估"
		switch {
		case st.evaluated == 0:
			node.Status = "未评估"
		case st.evaluated >= st.total:
			node.Status = "已评估"
		default:
			node.Status = "评估中"
		}
		node.Meta = map[string]any{
			"indicator_count": st.total,
			"evaluated_count": st.evaluated,
			"progress":        progressPercent(st.evaluated, st.total),
		}
	}
	resp.Progress = prog
	return resp, nil
}
