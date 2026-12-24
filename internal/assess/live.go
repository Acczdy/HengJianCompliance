package assess

import (
	"fmt"
	"time"

	"data-security-assessor/internal/model"
)

// IndicatorBatchLive is a snapshot of an in-flight batch record generation so
// the graph can show running/pending/completed indicator states in real time.
type IndicatorBatchLive struct {
	Running      bool       `json:"running"`
	BatchID      string     `json:"batch_id,omitempty"`
	ProjectID    string     `json:"project_id,omitempty"`
	StandardID   string     `json:"standard_id,omitempty"`
	Total        int        `json:"total"`
	Done         int        `json:"done"`
	RunningIDs   []string   `json:"running_ids,omitempty"`
	CompletedIDs []string   `json:"completed_ids,omitempty"`
	CurrentID    string     `json:"current_id,omitempty"`
	CurrentTitle string     `json:"current_title,omitempty"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	UpdatedAt    *time.Time `json:"updated_at,omitempty"`
}

type indicatorBatch struct {
	id          string
	projectID   string
	standardID  string
	total       int
	running     map[string]bool
	completed   map[string]bool
	currentID   string
	currentName string
	startedAt   time.Time
	updatedAt   time.Time
	active      bool
}

func indicatorBatchKey(projectID, standardID string) string {
	return projectID + "|" + standardID
}

func (s *Service) beginIndicatorBatch(projectID, standardID string, indicators []model.Indicator) string {
	key := indicatorBatchKey(projectID, standardID)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.batches == nil {
		s.batches = map[string]*indicatorBatch{}
	}
	s.batches[key] = &indicatorBatch{
		id:         fmt.Sprintf("batch-%d", now.UnixNano()),
		projectID:  projectID,
		standardID: standardID,
		total:      len(indicators),
		running:    map[string]bool{},
		completed:  map[string]bool{},
		startedAt:  now,
		updatedAt:  now,
		active:     true,
	}
	return key
}

func (s *Service) markIndicatorRunning(key, indicatorID, title string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.batches[key]
	if b == nil {
		return
	}
	b.running[indicatorID] = true
	b.currentID = indicatorID
	b.currentName = title
	b.updatedAt = time.Now()
}

func (s *Service) markIndicatorDone(key, indicatorID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.batches[key]
	if b == nil {
		return
	}
	delete(b.running, indicatorID)
	b.completed[indicatorID] = true
	b.updatedAt = time.Now()
}

func (s *Service) endIndicatorBatch(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b := s.batches[key]; b != nil {
		b.active = false
		b.updatedAt = time.Now()
	}
}

// LiveIndicatorBatch returns the active batch snapshot, or the last completed
// batch identifier so the graph can detect a new generation even when the
// resulting statuses are unchanged.
func (s *Service) LiveIndicatorBatch(projectID, standardID string) IndicatorBatchLive {
	key := indicatorBatchKey(projectID, standardID)
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.batches[key]
	if b == nil {
		return IndicatorBatchLive{}
	}
	out := IndicatorBatchLive{
		Running:      b.active,
		BatchID:      b.id,
		ProjectID:    b.projectID,
		StandardID:   b.standardID,
		Total:        b.total,
		Done:         len(b.completed),
		CurrentID:    b.currentID,
		CurrentTitle: b.currentName,
	}
	for id := range b.running {
		out.RunningIDs = append(out.RunningIDs, id)
	}
	for id := range b.completed {
		out.CompletedIDs = append(out.CompletedIDs, id)
	}
	if !b.startedAt.IsZero() {
		t := b.startedAt
		out.StartedAt = &t
	}
	if !b.updatedAt.IsZero() {
		t := b.updatedAt
		out.UpdatedAt = &t
	}
	return out
}

// ApplyIndicatorLive overlays live batch progress onto an indicator graph.
func ApplyIndicatorLive(resp *model.GraphResponse, live IndicatorBatchLive) {
	if resp == nil || !live.Running || resp.Mode != "indicator" {
		return
	}
	running := map[string]bool{}
	for _, id := range live.RunningIDs {
		running[id] = true
	}
	completed := map[string]bool{}
	for _, id := range live.CompletedIDs {
		completed[id] = true
	}
	activeID := ""
	for i := range resp.Nodes {
		n := &resp.Nodes[i]
		if n.Type != "indicator" {
			continue
		}
		indID := n.ID
		if len(indID) > len("indicator:") && indID[:len("indicator:")] == "indicator:" {
			indID = indID[len("indicator:"):]
		}
		if running[indID] {
			n.Status = "running"
			if n.Meta == nil {
				n.Meta = map[string]any{}
			}
			n.Meta["summary"] = "正在生成测评记录"
			if activeID == "" || indID == live.CurrentID {
				activeID = n.ID
			}
		} else if !completed[indID] {
			n.Status = "未评估"
			if n.Meta != nil {
				delete(n.Meta, "risk_level")
				delete(n.Meta, "record_id")
				delete(n.Meta, "analysis")
			}
		}
	}
	for i := range resp.Nodes {
		n := &resp.Nodes[i]
		if n.Type == "category" {
			total, done, runningCount := 0, 0, 0
			for j := range resp.Nodes {
				ind := &resp.Nodes[j]
				if ind.Type != "indicator" || ind.Group != n.Label {
					continue
				}
				total++
				indID := ind.ID
				if len(indID) > len("indicator:") && indID[:len("indicator:")] == "indicator:" {
					indID = indID[len("indicator:"):]
				}
				if completed[indID] {
					done++
				} else if running[indID] {
					runningCount++
				}
			}
			status := "未评估"
			if total > 0 && done >= total {
				status = "已评估"
			} else if done > 0 || runningCount > 0 {
				status = "评估中"
			}
			n.Status = status
			if n.Meta == nil {
				n.Meta = map[string]any{}
			}
			n.Meta["evaluated_count"] = done
			n.Meta["indicator_count"] = total
			if total > 0 {
				n.Meta["progress"] = done * 100 / total
			}
		}
		if n.Type == "project" {
			n.Status = "running"
			if n.Meta == nil {
				n.Meta = map[string]any{}
			}
			n.Meta["evaluated_count"] = live.Done
			n.Meta["indicator_count"] = live.Total
		}
	}
	resp.Running = true
	resp.ActiveNodeID = activeID
	pct := 0
	if live.Total > 0 {
		pct = live.Done * 100 / live.Total
	}
	label := fmt.Sprintf("正在生成测评记录：已完成 %d/%d", live.Done, live.Total)
	if live.CurrentTitle != "" {
		label = fmt.Sprintf("正在生成测评记录 %d/%d：%s", live.Done+1, live.Total, live.CurrentTitle)
	}
	resp.Progress = model.AssessmentProgress{
		Running:           true,
		ProjectID:         live.ProjectID,
		TotalChecks:       live.Total,
		CompletedChecks:   live.Done,
		Percent:           pct,
		CurrentCheckTitle: live.CurrentTitle,
		Label:             label,
		StartedAt:         live.StartedAt,
	}
}
