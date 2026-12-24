package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/util"
)

type Store struct {
	dir string
	mu  sync.RWMutex

	keyMu          sync.Mutex
	masterKeyBytes []byte
}

func New(dir string) (*Store, error) {
	s := &Store{dir: dir}
	for _, d := range []string{
		dir,
		filepath.Join(dir, "standards"),
		filepath.Join(dir, "evidence"),
		filepath.Join(dir, "uploads"),
		filepath.Join(dir, "transcripts"),
		filepath.Join(dir, "memory"),
		filepath.Join(dir, "skills"),
		filepath.Join(dir, "tool_outputs"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	if err := s.migrateSecrets(); err != nil {
		return nil, err
	}
	return s, nil
}

var idRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)

func validID(id string) bool { return idRe.MatchString(id) }

func (s *Store) Dir() string { return s.dir }

func (s *Store) UploadsDir() string     { return filepath.Join(s.dir, "uploads") }
func (s *Store) TranscriptsDir() string { return filepath.Join(s.dir, "transcripts") }
func (s *Store) MemoryDir() string      { return filepath.Join(s.dir, "memory") }
func (s *Store) UserSkillsDir() string  { return filepath.Join(s.dir, "skills") }
func (s *Store) ToolOutputDir() string  { return filepath.Join(s.dir, "tool_outputs") }

func (s *Store) configPath() string    { return filepath.Join(s.dir, "config.json") }
func (s *Store) standardsPath() string { return filepath.Join(s.dir, "standards.json") }
func (s *Store) standardsDir() string  { return filepath.Join(s.dir, "standards") }
func (s *Store) evidencePath() string  { return filepath.Join(s.dir, "evidence.json") }
func (s *Store) evidenceDir() string   { return filepath.Join(s.dir, "evidence") }
func (s *Store) recordsPath() string   { return filepath.Join(s.dir, "records.json") }
func (s *Store) projectsPath() string  { return filepath.Join(s.dir, "projects.json") }
func (s *Store) sessionsPath() string  { return filepath.Join(s.dir, "sessions.json") }
func (s *Store) mcpPath() string       { return filepath.Join(s.dir, "mcp_servers.json") }
func (s *Store) assetsPath() string    { return filepath.Join(s.dir, "assets.json") }
func (s *Store) assetRunsPath() string { return filepath.Join(s.dir, "asset_runs.json") }

func (s *Store) auditEventsPath() string    { return filepath.Join(s.dir, "audit_events.json") }
func (s *Store) sensitiveRulesPath() string { return filepath.Join(s.dir, "sensitive_rules.json") }

const maxAuditEvents = 10000

func (s *Store) reportTemplatesPath() string { return filepath.Join(s.dir, "report_templates.json") }
func (s *Store) reportsPath() string         { return filepath.Join(s.dir, "reports.json") }

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---------- Config ----------

func (s *Store) GetConfig() (model.AppConfig, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var cfg model.AppConfig
	if err := readJSON(s.configPath(), &cfg); err != nil {
		return cfg, err
	}
	if cfg.Providers == nil {
		cfg.Providers = []model.ProviderConfig{}
	}
	if err := s.decryptConfig(&cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (s *Store) SaveConfig(cfg model.AppConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.Providers == nil {
		cfg.Providers = []model.ProviderConfig{}
	}
	encrypted, err := s.configForDisk(cfg)
	if err != nil {
		return err
	}
	return writeJSON(s.configPath(), encrypted)
}

// ---------- Sensitive gateway rules ----------

// GetSensitiveRuleSet returns persisted custom rules, built-in overrides and
// hidden built-in rule IDs.
func (s *Store) GetSensitiveRuleSet() (model.SensitiveRuleSet, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var set model.SensitiveRuleSet
	if err := readJSON(s.sensitiveRulesPath(), &set); err != nil {
		return set, err
	}
	if set.Custom == nil {
		set.Custom = []model.SensitiveRule{}
	}
	if set.Overrides == nil {
		set.Overrides = map[string]model.SensitiveRule{}
	}
	if set.HiddenBuiltins == nil {
		set.HiddenBuiltins = []string{}
	}
	return set, nil
}

// SaveSensitiveRuleSet persists the sensitive rule customization layer.
func (s *Store) SaveSensitiveRuleSet(set model.SensitiveRuleSet) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if set.Custom == nil {
		set.Custom = []model.SensitiveRule{}
	}
	if set.Overrides == nil {
		set.Overrides = map[string]model.SensitiveRule{}
	}
	if set.HiddenBuiltins == nil {
		set.HiddenBuiltins = []string{}
	}
	return writeJSON(s.sensitiveRulesPath(), set)
}

// ---------- Standards ----------

func (s *Store) ListStandards() ([]model.StandardMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.StandardMeta
	if err := readJSON(s.standardsPath(), &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []model.StandardMeta{}
	}
	return list, nil
}

func (s *Store) GetStandard(id string) (*model.Standard, error) {
	if !validID(id) {
		return nil, os.ErrNotExist
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var st model.Standard
	if err := readJSON(filepath.Join(s.standardsDir(), id+".json"), &st); err != nil {
		return nil, err
	}
	if st.ID == "" {
		return nil, os.ErrNotExist
	}
	if st.Indicators == nil {
		st.Indicators = []model.Indicator{}
	}
	return &st, nil
}

func (s *Store) SaveStandard(st *model.Standard) error {
	if !validID(st.ID) {
		return fmt.Errorf("invalid standard id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if st.CreatedAt.IsZero() {
		st.CreatedAt = now
	}
	st.UpdatedAt = now
	st.IndicatorCount = len(st.Indicators)
	st.Chars = len([]rune(st.Text))
	st.Preview = util.Preview(st.Text, 240)
	for i := range st.Indicators {
		st.Indicators[i].StandardID = st.ID
		if st.Indicators[i].Order == 0 {
			st.Indicators[i].Order = i + 1
		}
	}
	if err := writeJSON(filepath.Join(s.standardsDir(), st.ID+".json"), st); err != nil {
		return err
	}
	var list []model.StandardMeta
	if err := readJSON(s.standardsPath(), &list); err != nil {
		return err
	}
	found := false
	for i := range list {
		if list[i].ID == st.ID {
			list[i] = st.StandardMeta
			found = true
			break
		}
	}
	if !found {
		list = append(list, st.StandardMeta)
	}
	return writeJSON(s.standardsPath(), list)
}

func (s *Store) DeleteStandard(id string) error {
	if !validID(id) {
		return os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = os.Remove(filepath.Join(s.standardsDir(), id+".json"))
	var list []model.StandardMeta
	if err := readJSON(s.standardsPath(), &list); err != nil {
		return err
	}
	out := list[:0]
	for _, m := range list {
		if m.ID != id {
			out = append(out, m)
		}
	}
	if err := writeJSON(s.standardsPath(), out); err != nil {
		return err
	}
	var records []model.AssessmentRecord
	if err := readJSON(s.recordsPath(), &records); err != nil {
		return err
	}
	kept := records[:0]
	for _, r := range records {
		if r.StandardID != id {
			kept = append(kept, r)
		}
	}
	return writeJSON(s.recordsPath(), kept)
}

// ---------- Evidence ----------

func (s *Store) ListEvidence() ([]model.EvidenceMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.EvidenceMeta
	if err := readJSON(s.evidencePath(), &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []model.EvidenceMeta{}
	}
	return list, nil
}

func (s *Store) GetEvidence(id string) (*model.EvidenceDoc, error) {
	if !validID(id) {
		return nil, os.ErrNotExist
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var doc model.EvidenceDoc
	if err := readJSON(filepath.Join(s.evidenceDir(), id+".json"), &doc); err != nil {
		return nil, err
	}
	if doc.ID == "" {
		return nil, os.ErrNotExist
	}
	if doc.Chunks == nil {
		doc.Chunks = []model.Chunk{}
	}
	return &doc, nil
}

func (s *Store) SaveEvidence(doc *model.EvidenceDoc) error {
	if !validID(doc.ID) {
		return fmt.Errorf("invalid evidence id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if doc.CreatedAt.IsZero() {
		doc.CreatedAt = now
	}
	doc.UpdatedAt = now
	doc.Chars = len([]rune(doc.Text))
	doc.ChunkCount = len(doc.Chunks)
	doc.Preview = util.Preview(doc.Text, 240)
	if err := writeJSON(filepath.Join(s.evidenceDir(), doc.ID+".json"), doc); err != nil {
		return err
	}
	var list []model.EvidenceMeta
	if err := readJSON(s.evidencePath(), &list); err != nil {
		return err
	}
	found := false
	for i := range list {
		if list[i].ID == doc.ID {
			list[i] = doc.EvidenceMeta
			found = true
			break
		}
	}
	if !found {
		list = append(list, doc.EvidenceMeta)
	}
	return writeJSON(s.evidencePath(), list)
}

func (s *Store) DeleteEvidence(id string) error {
	if !validID(id) {
		return os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = os.Remove(filepath.Join(s.evidenceDir(), id+".json"))
	var list []model.EvidenceMeta
	if err := readJSON(s.evidencePath(), &list); err != nil {
		return err
	}
	out := list[:0]
	for _, m := range list {
		if m.ID != id {
			out = append(out, m)
		}
	}
	return writeJSON(s.evidencePath(), out)
}

// ---------- Records ----------

func (s *Store) ListRecords() ([]model.AssessmentRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.AssessmentRecord
	if err := readJSON(s.recordsPath(), &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []model.AssessmentRecord{}
	}
	sort.SliceStable(list, func(i, j int) bool {
		return list[i].UpdatedAt.After(list[j].UpdatedAt)
	})
	return list, nil
}

func (s *Store) GetRecord(id string) (*model.AssessmentRecord, error) {
	list, err := s.ListRecords()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *Store) FindRecord(standardID, indicatorID string) (*model.AssessmentRecord, error) {
	list, err := s.ListRecords()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].StandardID == standardID && list[i].IndicatorID == indicatorID {
			return &list[i], nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *Store) FindRecordInProject(projectID, standardID, indicatorID string) (*model.AssessmentRecord, error) {
	return s.FindRecordInProjectForOwner(projectID, standardID, indicatorID, "")
}

// FindRecordInProjectForOwner scopes ad-hoc (project-less) records by owner so
// different users do not overwrite each other's records for the same indicator.
func (s *Store) FindRecordInProjectForOwner(projectID, standardID, indicatorID, ownerID string) (*model.AssessmentRecord, error) {
	list, err := s.ListRecords()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ProjectID != projectID || list[i].StandardID != standardID || list[i].IndicatorID != indicatorID {
			continue
		}
		if strings.TrimSpace(projectID) == "" && ownerID != "" && list[i].OwnerID != ownerID {
			continue
		}
		return &list[i], nil
	}
	return nil, os.ErrNotExist
}

func (s *Store) SaveRecord(rec *model.AssessmentRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.AssessmentRecord
	if err := readJSON(s.recordsPath(), &list); err != nil {
		return err
	}
	now := time.Now()
	if rec.ID == "" {
		rec.ID = util.NewID("rec")
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	if rec.Evidence == nil {
		rec.Evidence = []model.EvidenceRef{}
	}
	if rec.Gaps == nil {
		rec.Gaps = []string{}
	}
	if rec.Recommendations == nil {
		rec.Recommendations = []string{}
	}
	found := false
	for i := range list {
		if list[i].ID == rec.ID {
			list[i] = *rec
			found = true
			break
		}
	}
	if !found {
		list = append(list, *rec)
	}
	return writeJSON(s.recordsPath(), list)
}

func (s *Store) DeleteRecordsByIndicator(standardID, indicatorID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.AssessmentRecord
	if err := readJSON(s.recordsPath(), &list); err != nil {
		return err
	}
	out := list[:0]
	for _, r := range list {
		if r.StandardID == standardID && r.IndicatorID == indicatorID {
			continue
		}
		out = append(out, r)
	}
	return writeJSON(s.recordsPath(), out)
}

func (s *Store) DeleteRecord(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.AssessmentRecord
	if err := readJSON(s.recordsPath(), &list); err != nil {
		return err
	}
	out := list[:0]
	for _, r := range list {
		if r.ID != id {
			out = append(out, r)
		}
	}
	return writeJSON(s.recordsPath(), out)
}

// ---------- Projects ----------

func (s *Store) ListProjects() ([]model.Project, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.Project
	if err := readJSON(s.projectsPath(), &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []model.Project{}
	}
	sort.SliceStable(list, func(i, j int) bool {
		return list[i].UpdatedAt.After(list[j].UpdatedAt)
	})
	return list, nil
}

func (s *Store) GetProject(id string) (*model.Project, error) {
	if !validID(id) {
		return nil, os.ErrNotExist
	}
	list, err := s.ListProjects()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *Store) SaveProject(p *model.Project) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.Project
	if err := readJSON(s.projectsPath(), &list); err != nil {
		return err
	}
	now := time.Now()
	if p.ID == "" {
		p.ID = util.NewID("proj")
	}
	if !validID(p.ID) {
		return fmt.Errorf("invalid project id")
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	if p.DocIDs == nil {
		p.DocIDs = []string{}
	}
	found := false
	for i := range list {
		if list[i].ID == p.ID {
			list[i] = *p
			found = true
			break
		}
	}
	if !found {
		list = append(list, *p)
	}
	return writeJSON(s.projectsPath(), list)
}

func (s *Store) DeleteProject(id string) error {
	if !validID(id) {
		return os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.Project
	if err := readJSON(s.projectsPath(), &list); err != nil {
		return err
	}
	out := list[:0]
	for _, p := range list {
		if p.ID != id {
			out = append(out, p)
		}
	}
	if err := writeJSON(s.projectsPath(), out); err != nil {
		return err
	}
	// Remove records belonging to the project.
	var records []model.AssessmentRecord
	if err := readJSON(s.recordsPath(), &records); err != nil {
		return err
	}
	kept := records[:0]
	for _, r := range records {
		if r.ProjectID != id {
			kept = append(kept, r)
		}
	}
	if err := writeJSON(s.recordsPath(), kept); err != nil {
		return err
	}
	// Remove overall reports belonging to the project.
	var reports []model.Report
	if err := readJSON(s.reportsPath(), &reports); err != nil {
		return err
	}
	keptReports := reports[:0]
	for _, r := range reports {
		if r.ProjectID != id {
			keptReports = append(keptReports, r)
		}
	}
	if err := writeJSON(s.reportsPath(), keptReports); err != nil {
		return err
	}
	// Remove assets belonging to the project.
	var assets []model.Asset
	if err := readJSON(s.assetsPath(), &assets); err != nil {
		return err
	}
	keptAssets := assets[:0]
	removedAssetIDs := map[string]bool{}
	for _, a := range assets {
		if a.ProjectID == id {
			removedAssetIDs[a.ID] = true
		} else {
			keptAssets = append(keptAssets, a)
		}
	}
	if err := writeJSON(s.assetsPath(), keptAssets); err != nil {
		return err
	}
	if len(removedAssetIDs) > 0 {
		var runs []model.AssetCheckRun
		if err := readJSON(s.assetRunsPath(), &runs); err != nil {
			return err
		}
		keptRuns := runs[:0]
		for _, r := range runs {
			if r.ProjectID != id && !removedAssetIDs[r.AssetID] {
				keptRuns = append(keptRuns, r)
			}
		}
		if err := writeJSON(s.assetRunsPath(), keptRuns); err != nil {
			return err
		}
	}
	// Unlink sessions from the deleted project.
	var sessions []model.SessionMeta
	if err := readJSON(s.sessionsPath(), &sessions); err != nil {
		return err
	}
	changed := false
	for i := range sessions {
		if sessions[i].ProjectID == id {
			sessions[i].ProjectID = ""
			changed = true
		}
	}
	if changed {
		return writeJSON(s.sessionsPath(), sessions)
	}
	return nil
}

// ---------- Assets & remote check runs ----------

func (s *Store) ListAssets() ([]model.Asset, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.Asset
	if err := readJSON(s.assetsPath(), &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []model.Asset{}
	}
	for i := range list {
		if err := s.decryptAsset(&list[i]); err != nil {
			return nil, err
		}
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].UpdatedAt.After(list[j].UpdatedAt) })
	return list, nil
}

func (s *Store) GetAsset(id string) (*model.Asset, error) {
	if !validID(id) {
		return nil, os.ErrNotExist
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.Asset
	if err := readJSON(s.assetsPath(), &list); err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			a := list[i]
			if err := s.decryptAsset(&a); err != nil {
				return nil, err
			}
			return &a, nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *Store) SaveAsset(a *model.Asset) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.Asset
	if err := readJSON(s.assetsPath(), &list); err != nil {
		return err
	}
	now := time.Now()
	if a.ID == "" {
		a.ID = util.NewID("asset")
		a.CreatedAt = now
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	if a.Tags == nil {
		a.Tags = []string{}
	}
	stored, err := s.encryptAssetForDisk(*a)
	if err != nil {
		return err
	}
	found := false
	for i := range list {
		if list[i].ID == a.ID {
			list[i] = stored
			found = true
			break
		}
	}
	if !found {
		list = append(list, stored)
	}
	return writeJSON(s.assetsPath(), list)
}

func (s *Store) DeleteAsset(id string) error {
	if !validID(id) {
		return os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.Asset
	if err := readJSON(s.assetsPath(), &list); err != nil {
		return err
	}
	out := make([]model.Asset, 0, len(list))
	found := false
	for _, a := range list {
		if a.ID == id {
			found = true
			continue
		}
		out = append(out, a)
	}
	if !found {
		return os.ErrNotExist
	}
	if err := writeJSON(s.assetsPath(), out); err != nil {
		return err
	}
	var runs []model.AssetCheckRun
	if err := readJSON(s.assetRunsPath(), &runs); err != nil {
		return err
	}
	kept := make([]model.AssetCheckRun, 0, len(runs))
	for _, r := range runs {
		if r.AssetID != id {
			kept = append(kept, r)
		}
	}
	return writeJSON(s.assetRunsPath(), kept)
}

func (s *Store) ListAssetRuns() ([]model.AssetCheckRun, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.AssetCheckRun
	if err := readJSON(s.assetRunsPath(), &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []model.AssetCheckRun{}
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].StartedAt.After(list[j].StartedAt) })
	return list, nil
}

func (s *Store) GetAssetCheckRun(id string) (*model.AssetCheckRun, error) {
	if !validID(id) {
		return nil, os.ErrNotExist
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.AssetCheckRun
	if err := readJSON(s.assetRunsPath(), &list); err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			r := list[i]
			return &r, nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *Store) SaveAssetCheckRun(run *model.AssetCheckRun) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.AssetCheckRun
	if err := readJSON(s.assetRunsPath(), &list); err != nil {
		return err
	}
	now := time.Now()
	if run.ID == "" {
		run.ID = util.NewID("run")
	}
	if run.StartedAt.IsZero() {
		run.StartedAt = now
	}
	run.UpdatedAt = now
	if run.Results == nil {
		run.Results = []model.AssetCheckResult{}
	}
	found := false
	for i := range list {
		if list[i].ID == run.ID {
			list[i] = *run
			found = true
			break
		}
	}
	if !found {
		list = append(list, *run)
	}
	return writeJSON(s.assetRunsPath(), list)
}

// ---------- Audit events ----------

// SaveAuditEvent appends an audit event, keeping at most maxAuditEvents most
// recent entries.
func (s *Store) SaveAuditEvent(ev *model.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.AuditEvent
	if err := readJSON(s.auditEventsPath(), &list); err != nil {
		return err
	}
	if ev.ID == "" {
		ev.ID = util.NewID("evt")
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	prevHash := ""
	if len(list) > 0 {
		prevHash = list[len(list)-1].Hash
	}
	ev.PrevHash = prevHash
	ev.Hash = auditEventDigest(ev, prevHash)
	list = append(list, *ev)
	if len(list) > maxAuditEvents {
		list = list[len(list)-maxAuditEvents:]
	}
	return writeJSON(s.auditEventsPath(), list)
}

// ListAuditEvents returns audit events in chronological order (oldest first).
func (s *Store) ListAuditEvents() ([]model.AuditEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.AuditEvent
	if err := readJSON(s.auditEventsPath(), &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []model.AuditEvent{}
	}
	sort.SliceStable(list, func(i, j int) bool {
		return list[i].Time.Before(list[j].Time)
	})
	return list, nil
}

// ---------- Report Templates ----------

func (s *Store) ListReportTemplates() ([]model.ReportTemplate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.ReportTemplate
	if err := readJSON(s.reportTemplatesPath(), &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []model.ReportTemplate{}
	}
	return list, nil
}

func (s *Store) GetReportTemplate(id string) (*model.ReportTemplate, error) {
	if !validID(id) {
		return nil, os.ErrNotExist
	}
	list, err := s.ListReportTemplates()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *Store) SaveReportTemplate(tpl *model.ReportTemplate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.ReportTemplate
	if err := readJSON(s.reportTemplatesPath(), &list); err != nil {
		return err
	}
	now := time.Now()
	if tpl.ID == "" {
		tpl.ID = util.NewID("rtpl")
	}
	if !validID(tpl.ID) {
		return fmt.Errorf("invalid report template id")
	}
	if tpl.CreatedAt.IsZero() {
		tpl.CreatedAt = now
	}
	tpl.UpdatedAt = now
	found := false
	for i := range list {
		if list[i].ID == tpl.ID {
			if tpl.CreatedAt.IsZero() {
				tpl.CreatedAt = list[i].CreatedAt
			}
			list[i] = *tpl
			found = true
			break
		}
	}
	if !found {
		list = append(list, *tpl)
	}
	return writeJSON(s.reportTemplatesPath(), list)
}

func (s *Store) DeleteReportTemplate(id string) error {
	if !validID(id) {
		return os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.ReportTemplate
	if err := readJSON(s.reportTemplatesPath(), &list); err != nil {
		return err
	}
	out := list[:0]
	for _, t := range list {
		if t.ID != id {
			out = append(out, t)
		}
	}
	return writeJSON(s.reportTemplatesPath(), out)
}

// ---------- Reports ----------

func (s *Store) ListReports() ([]model.Report, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.Report
	if err := readJSON(s.reportsPath(), &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []model.Report{}
	}
	sort.SliceStable(list, func(i, j int) bool {
		return list[i].UpdatedAt.After(list[j].UpdatedAt)
	})
	return list, nil
}

func (s *Store) GetReport(id string) (*model.Report, error) {
	if !validID(id) {
		return nil, os.ErrNotExist
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.Report
	if err := readJSON(s.reportsPath(), &list); err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			r := list[i]
			return &r, nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *Store) SaveReport(rpt *model.Report) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.Report
	if err := readJSON(s.reportsPath(), &list); err != nil {
		return err
	}
	now := time.Now()
	if rpt.ID == "" {
		rpt.ID = util.NewID("rpt")
	}
	if !validID(rpt.ID) {
		return fmt.Errorf("invalid report id")
	}
	if rpt.CreatedAt.IsZero() {
		rpt.CreatedAt = now
	}
	rpt.UpdatedAt = now
	if rpt.RecordIDs == nil {
		rpt.RecordIDs = []string{}
	}
	if rpt.RecordsByConclusion == nil {
		rpt.RecordsByConclusion = map[string]int{}
	}
	if rpt.RiskCounts == nil {
		rpt.RiskCounts = map[string]int{}
	}
	found := false
	for i := range list {
		if list[i].ID == rpt.ID {
			if rpt.CreatedAt.IsZero() {
				rpt.CreatedAt = list[i].CreatedAt
			}
			list[i] = *rpt
			found = true
			break
		}
	}
	if !found {
		list = append(list, *rpt)
	}
	return writeJSON(s.reportsPath(), list)
}

func (s *Store) DeleteReport(id string) error {
	if !validID(id) {
		return os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.Report
	if err := readJSON(s.reportsPath(), &list); err != nil {
		return err
	}
	out := list[:0]
	for _, r := range list {
		if r.ID != id {
			out = append(out, r)
		}
	}
	return writeJSON(s.reportsPath(), out)
}

// ---------- Sessions ----------

func (s *Store) ListSessions() ([]model.SessionMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.SessionMeta
	if err := readJSON(s.sessionsPath(), &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []model.SessionMeta{}
	}
	sort.SliceStable(list, func(i, j int) bool {
		return list[i].UpdatedAt.After(list[j].UpdatedAt)
	})
	return list, nil
}

func (s *Store) GetSession(id string) (*model.SessionMeta, error) {
	list, err := s.ListSessions()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *Store) SaveSession(meta *model.SessionMeta) error {
	if meta.ID != "" && !validID(meta.ID) {
		return fmt.Errorf("invalid session id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.SessionMeta
	if err := readJSON(s.sessionsPath(), &list); err != nil {
		return err
	}
	now := time.Now()
	if meta.ID == "" {
		meta.ID = util.NewID("sess")
	}
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = now
	}
	meta.UpdatedAt = now
	found := false
	for i := range list {
		if list[i].ID == meta.ID {
			list[i] = *meta
			found = true
			break
		}
	}
	if !found {
		list = append(list, *meta)
	}
	return writeJSON(s.sessionsPath(), list)
}

func (s *Store) DeleteSession(id string) error {
	if !validID(id) {
		return os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.SessionMeta
	if err := readJSON(s.sessionsPath(), &list); err != nil {
		return err
	}
	out := list[:0]
	for _, m := range list {
		if m.ID != id {
			out = append(out, m)
		}
	}
	_ = os.Remove(filepath.Join(s.TranscriptsDir(), id+".jsonl"))
	_ = os.RemoveAll(filepath.Join(s.TranscriptsDir(), id))
	return writeJSON(s.sessionsPath(), out)
}

// ---------- MCP ----------

func (s *Store) ListMCP() ([]model.MCPServerConfig, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []model.MCPServerConfig
	if err := readJSON(s.mcpPath(), &list); err != nil {
		return nil, err
	}
	if list == nil {
		list = []model.MCPServerConfig{}
	}
	return list, nil
}

func (s *Store) SaveMCP(cfg *model.MCPServerConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.MCPServerConfig
	if err := readJSON(s.mcpPath(), &list); err != nil {
		return err
	}
	if cfg.ID == "" {
		cfg.ID = util.NewID("mcp")
	}
	found := false
	for i := range list {
		if list[i].ID == cfg.ID {
			list[i] = *cfg
			found = true
			break
		}
	}
	if !found {
		list = append(list, *cfg)
	}
	return writeJSON(s.mcpPath(), list)
}

func (s *Store) DeleteMCP(id string) error {
	if !validID(id) {
		return os.ErrNotExist
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []model.MCPServerConfig
	if err := readJSON(s.mcpPath(), &list); err != nil {
		return err
	}
	out := list[:0]
	for _, c := range list {
		if c.ID != id {
			out = append(out, c)
		}
	}
	return writeJSON(s.mcpPath(), out)
}

// ---------- Uploads ----------

func (s *Store) SaveUpload(id, filename string, data []byte) (string, error) {
	safe := util.SafeFilename(filename)
	path := filepath.Join(s.UploadsDir(), fmt.Sprintf("%s__%s", id, safe))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func (s *Store) RemoveUpload(path string) {
	if path != "" && strings.HasPrefix(filepath.Clean(path), filepath.Clean(s.UploadsDir())+string(os.PathSeparator)) {
		_ = os.Remove(path)
	}
}
