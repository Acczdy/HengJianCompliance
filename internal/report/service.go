package report

import (
	"embed"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

const (
	// DefaultTemplateID is used when no template is explicitly selected.
	DefaultTemplateID  = "builtin-report-standard"
	TemplateStandardID = "builtin-report-standard"
	TemplateDJBHID     = "builtin-report-djbh"
	TemplateBriefID    = "builtin-report-brief"
)

var (
	ErrTemplateNotFound = errors.New("未找到报告模板")
	ErrTemplateBuiltin  = errors.New("内置报告模板不可删除，可复制后修改")
	ErrReportNotFound   = errors.New("未找到报告")
)

//go:embed templates/*.tmpl
var templatesFS embed.FS

type builtinTemplate struct {
	ID          string
	Name        string
	Description string
	File        string
	Version     int
}

const currentBuiltinTemplateVersion = 2

var builtinTemplates = []builtinTemplate{
	{
		ID:          TemplateStandardID,
		Name:        "数据安全评估报告模板（完整版）",
		Description: "完整版整体评估报告，包含封面信息、执行摘要、结论统计、风险统计、指标汇总、主要问题、差距汇总、整改建议、分项测评记录及证据索引。",
		File:        "templates/standard.tmpl",
	},
	{
		ID:          TemplateDJBHID,
		Name:        "等级保护测评报告模板",
		Description: "等级保护测评风格，包含测评概述、测评结论汇总、安全控制领域分项结果、主要问题与整改建议及证据附录。",
		File:        "templates/djbh.tmpl",
	},
	{
		ID:          TemplateBriefID,
		Name:        "简洁测评报告模板",
		Description: "一页纸简洁版测评报告，包含总体结论、主要问题、整改建议及逐条测评结论列表。",
		File:        "templates/brief.tmpl",
	},
	{
		ID:          "builtin-report-djbh-level1",
		Name:        "等级保护一级测评报告模板",
		Description: "等级保护第一级测评报告，包含测评概述、结论汇总、分项结果、主要问题与整改建议及证据附录。",
		File:        "templates/djbh-l1.tmpl",
	},
	{
		ID:          "builtin-report-djbh-level2",
		Name:        "等级保护二级测评报告模板",
		Description: "等级保护第二级测评报告，包含测评概述、结论汇总、分项结果、主要问题与整改建议及证据附录。",
		File:        "templates/djbh-l2.tmpl",
	},
	{
		ID:          "builtin-report-djbh-level3",
		Name:        "等级保护三级测评报告模板",
		Description: "等级保护第三级测评报告，包含测评概述、结论汇总、分项结果、主要问题与整改建议及证据附录。",
		File:        "templates/djbh-l3.tmpl",
	},
	{
		ID:          "builtin-report-gbt45577",
		Name:        "数据安全风险评估报告模板",
		Description: "数据安全风险评估报告风格，包含评估概述、风险识别与统计、风险维度汇总、主要风险、整改建议及分项记录与证据索引。",
		File:        "templates/gbt45577.tmpl",
	},
	{
		ID:          "builtin-report-gbt43697",
		Name:        "数据分类分级评估报告模板",
		Description: "数据分类分级评估报告风格，包含评估概述、分类分级结论、规则与目录差距、整改建议及分项评估记录。",
		File:        "templates/gbt43697.tmpl",
	},
	{
		ID:          "builtin-report-gbt39786",
		Name:        "密码应用安全性评估报告模板",
		Description: "密码应用评估报告风格，包含评估概述、密码应用层面汇总、主要问题、整改建议及分项评估记录。",
		File:        "templates/gbt39786.tmpl",
	},
	{
		ID:          "builtin-report-pipl",
		Name:        "个人信息保护合规评估报告模板",
		Description: "个人信息保护合规评估报告风格，包含评估概述、合规结论、个人信息处理活动指标汇总、主要问题与整改建议。",
		File:        "templates/pipl.tmpl",
	},
	{
		ID:          "builtin-report-pipl-audit",
		Name:        "个人信息保护合规审计报告模板",
		Description: "个人信息保护合规审计报告风格，包含审计概述、审计结论、审计发现、整改建议及分项审计记录。",
		File:        "templates/pipl-audit.tmpl",
	},
	{
		ID:          "builtin-report-data-security-law",
		Name:        "数据安全合规评估报告模板",
		Description: "数据安全法/网络数据安全管理条例合规评估报告风格，包含评估概述、法定义务指标汇总、主要问题与整改建议。",
		File:        "templates/data-security-law.tmpl",
	},
	{
		ID:          "builtin-report-cybersecurity-law",
		Name:        "网络安全合规评估报告模板",
		Description: "网络安全法/关基条例合规评估报告风格，包含评估概述、法定义务指标汇总、主要问题与整改建议。",
		File:        "templates/cybersecurity-law.tmpl",
	},
	{
		ID:          "builtin-report-crossborder",
		Name:        "数据出境安全评估报告模板",
		Description: "数据出境安全评估报告风格，包含评估概述、出境场景与数据识别汇总、风险与差距、整改建议及证据索引。",
		File:        "templates/crossborder.tmpl",
	},
}

// Service generates overall assessment reports from per-indicator records and
// manages customizable report templates.
type Service struct {
	store *store.Store
}

func NewService(st *store.Store) *Service {
	return &Service{store: st}
}

// SeedTemplates seeds the embedded built-in report templates if they are
// missing. Existing templates (including user-edited built-ins) are preserved.
func SeedTemplates(st *store.Store) error {
	if st == nil {
		return errors.New("report: nil store")
	}
	for _, bt := range builtinTemplates {
		raw, err := templatesFS.ReadFile(bt.File)
		if err != nil {
			return fmt.Errorf("report: read embedded template %s: %w", bt.File, err)
		}
		content := string(raw)
		if err := ValidateTemplate(content); err != nil {
			return fmt.Errorf("report: embedded template %s is invalid: %w", bt.ID, err)
		}
		if existing, getErr := st.GetReportTemplate(bt.ID); getErr == nil {
			// Upgrade built-in templates when the embedded schema version increases;
			// once upgraded, user edits are preserved on later seeds.
			if existing.Builtin && existing.BuiltinVersion < currentBuiltinTemplateVersion {
				existing.Content = content
				if strings.TrimSpace(existing.Name) == "" {
					existing.Name = bt.Name
				}
				if strings.TrimSpace(existing.Description) == "" {
					existing.Description = bt.Description
				}
				existing.BuiltinVersion = currentBuiltinTemplateVersion
				if saveErr := st.SaveReportTemplate(existing); saveErr != nil {
					return fmt.Errorf("report: upgrade template %s: %w", bt.ID, saveErr)
				}
			}
			continue
		} else if !errors.Is(getErr, os.ErrNotExist) {
			return fmt.Errorf("report: load template %s: %w", bt.ID, getErr)
		}
		tpl := &model.ReportTemplate{
			ID:             bt.ID,
			Name:           bt.Name,
			Description:    bt.Description,
			Content:        content,
			Builtin:        true,
			BuiltinVersion: currentBuiltinTemplateVersion,
		}
		if err := st.SaveReportTemplate(tpl); err != nil {
			return fmt.Errorf("report: seed template %s: %w", bt.ID, err)
		}
	}
	return nil
}

// GenerateReportRequest describes the target of an overall report generation.
type GenerateReportRequest struct {
	OwnerID    string `json:"-"`
	ProjectID  string `json:"project_id"`
	StandardID string `json:"standard_id"`
	TemplateID string `json:"template_id"`
	Title      string `json:"title"`
	ReportDate string `json:"report_date"`
}

// Generate builds and saves an overall assessment report from existing
// assessment records using the requested (or default) report template.
func (s *Service) Generate(req GenerateReportRequest) (*model.Report, error) {
	if s == nil || s.store == nil {
		return nil, errors.New("报告服务未初始化")
	}

	projectID := strings.TrimSpace(req.ProjectID)
	standardID := strings.TrimSpace(req.StandardID)
	var project *model.Project
	if projectID != "" {
		p, err := s.store.GetProject(projectID)
		if err != nil {
			return nil, fmt.Errorf("未找到项目: %s", projectID)
		}
		project = p
		standardID = strings.TrimSpace(p.StandardID)
	} else if standardID == "" {
		return nil, errors.New("请指定项目或标准")
	}

	all, err := s.store.ListRecords()
	if err != nil {
		return nil, err
	}
	records := make([]model.AssessmentRecord, 0)
	for _, rec := range all {
		if project != nil {
			if rec.ProjectID != project.ID {
				continue
			}
		} else {
			if rec.StandardID != standardID || rec.ProjectID != "" {
				continue
			}
			if req.OwnerID != "" && rec.OwnerID != req.OwnerID {
				continue
			}
		}
		records = append(records, rec)
	}
	if len(records) == 0 {
		return nil, errors.New("没有可汇总的测评记录，请先生成测评记录")
	}

	var standard *model.Standard
	if standardID != "" {
		if st, serr := s.store.GetStandard(standardID); serr == nil {
			standard = st
		}
	}
	standardName := ""
	if standard != nil {
		standardName = standard.Name
	} else if project != nil && strings.TrimSpace(project.StandardName) != "" {
		standardName = project.StandardName
	} else if len(records) > 0 {
		standardName = records[0].StandardName
	}

	sortRecordsByStandard(records, standard)

	tplID := strings.TrimSpace(req.TemplateID)
	if tplID == "" {
		tplID = DefaultTemplateID
	}
	tpl, err := s.store.GetReportTemplate(tplID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("未找到报告模板: %s", tplID)
		}
		return nil, err
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		if project != nil && strings.TrimSpace(project.Name) != "" {
			title = project.Name + "测评报告"
		} else if standardName != "" {
			title = standardName + "测评报告"
		} else {
			title = "测评报告"
		}
	}
	now := time.Now()
	reportDate := strings.TrimSpace(req.ReportDate)
	if reportDate == "" {
		reportDate = now.Format("2006-01-02")
	}
	generatedAt := now.Format("2006-01-02 15:04:05")

	projectName, projectDesc := "", ""
	if project != nil {
		projectName = project.Name
		projectDesc = project.Description
	}

	materials := s.collectReportMaterials(project, records)
	data := buildReportData(buildInput{
		Title:              title,
		ProjectName:        projectName,
		ProjectDescription: projectDesc,
		StandardName:       standardName,
		TemplateName:       tpl.Name,
		ReportDate:         reportDate,
		GeneratedAt:        generatedAt,
		Standard:           standard,
		Records:            records,
		Materials:          materials,
	})

	content, err := executeTemplate(tpl.Content, data)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(content) == "" {
		return nil, errors.New("报告模板渲染结果为空，请检查模板内容")
	}

	recordIDs := make([]string, 0, len(records))
	for _, r := range records {
		recordIDs = append(recordIDs, r.ID)
	}
	conclusionCounts := map[string]int{"符合": 0, "部分符合": 0, "不符合": 0, "不适用": 0}
	riskCounts := map[string]int{"高": 0, "中": 0, "低": 0}
	for _, r := range records {
		if c := strings.TrimSpace(r.Conclusion); c != "" {
			conclusionCounts[c]++
		}
		if k := riskKey(r.RiskLevel); k != "" {
			riskCounts[k]++
		}
	}

	rpt := &model.Report{
		OwnerID:             req.OwnerID,
		ProjectID:           "",
		ProjectName:         projectName,
		StandardID:          standardID,
		StandardName:        standardName,
		TemplateID:          tpl.ID,
		TemplateName:        tpl.Name,
		Title:               title,
		Content:             content,
		RecordIDs:           recordIDs,
		RecordCount:         len(records),
		RecordsByConclusion: conclusionCounts,
		RiskCounts:          riskCounts,
	}
	if project != nil {
		rpt.ProjectID = project.ID
	}
	if err := s.store.SaveReport(rpt); err != nil {
		return nil, err
	}
	return rpt, nil
}

func sortRecordsByStandard(records []model.AssessmentRecord, standard *model.Standard) {
	order := map[string]int{}
	if standard != nil {
		for i, ind := range standard.Indicators {
			order[ind.ID] = i
		}
	}
	sort.SliceStable(records, func(i, j int) bool {
		ri, oki := order[records[i].IndicatorID]
		rj, okj := order[records[j].IndicatorID]
		if oki != okj {
			return oki // records with known indicators first, unknown at end
		}
		if oki && ri != rj {
			return ri < rj
		}
		if records[i].Clause != records[j].Clause {
			return records[i].Clause < records[j].Clause
		}
		if records[i].IndicatorTitle != records[j].IndicatorTitle {
			return records[i].IndicatorTitle < records[j].IndicatorTitle
		}
		return records[i].IndicatorID < records[j].IndicatorID
	})
}

// ---------- Reports ----------

func (s *Service) ListReports() ([]model.Report, error) {
	return s.store.ListReports()
}

func (s *Service) GetReport(id string) (*model.Report, error) {
	rpt, err := s.store.GetReport(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrReportNotFound
		}
		return nil, err
	}
	return rpt, nil
}

func (s *Service) UpdateReport(id string, title, content *string) (*model.Report, error) {
	rpt, err := s.store.GetReport(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrReportNotFound
		}
		return nil, err
	}
	if title != nil {
		t := strings.TrimSpace(*title)
		if t == "" {
			return nil, errors.New("报告标题不能为空")
		}
		rpt.Title = t
	}
	if content != nil {
		rpt.Content = *content
	}
	if err := s.store.SaveReport(rpt); err != nil {
		return nil, err
	}
	return rpt, nil
}

func (s *Service) DeleteReport(id string) error {
	if _, err := s.store.GetReport(id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrReportNotFound
		}
		return err
	}
	return s.store.DeleteReport(id)
}

// ---------- Templates ----------

func (s *Service) ListTemplates() ([]model.ReportTemplate, error) {
	return s.store.ListReportTemplates()
}

func (s *Service) GetTemplate(id string) (*model.ReportTemplate, error) {
	tpl, err := s.store.GetReportTemplate(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrTemplateNotFound
		}
		return nil, err
	}
	return tpl, nil
}

func (s *Service) CreateTemplate(name, description, content string) (*model.ReportTemplate, error) {
	return s.CreateTemplateWithOwner(name, description, content, "")
}

func (s *Service) CreateTemplateWithOwner(name, description, content, ownerID string) (*model.ReportTemplate, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("模板名称不能为空")
	}
	if err := ValidateTemplate(content); err != nil {
		return nil, err
	}
	tpl := &model.ReportTemplate{
		OwnerID:     ownerID,
		Name:        name,
		Description: strings.TrimSpace(description),
		Content:     content,
	}
	if err := s.store.SaveReportTemplate(tpl); err != nil {
		return nil, err
	}
	return tpl, nil
}

func (s *Service) UpdateTemplate(id string, name, description, content *string) (*model.ReportTemplate, error) {
	tpl, err := s.store.GetReportTemplate(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrTemplateNotFound
		}
		return nil, err
	}
	if name != nil {
		n := strings.TrimSpace(*name)
		if n == "" {
			return nil, errors.New("模板名称不能为空")
		}
		tpl.Name = n
	}
	if description != nil {
		tpl.Description = strings.TrimSpace(*description)
	}
	if content != nil {
		if err := ValidateTemplate(*content); err != nil {
			return nil, err
		}
		tpl.Content = *content
	}
	if err := s.store.SaveReportTemplate(tpl); err != nil {
		return nil, err
	}
	return tpl, nil
}

func (s *Service) DeleteTemplate(id string) error {
	tpl, err := s.store.GetReportTemplate(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrTemplateNotFound
		}
		return err
	}
	if tpl.Builtin {
		return ErrTemplateBuiltin
	}
	return s.store.DeleteReportTemplate(id)
}

func (s *Service) collectReportMaterials(project *model.Project, records []model.AssessmentRecord) []model.EvidenceMeta {
	docs, err := s.store.ListEvidence()
	if err != nil {
		return nil
	}
	byID := make(map[string]model.EvidenceMeta, len(docs))
	for _, d := range docs {
		byID[d.ID] = d
	}
	ids := make([]string, 0)
	seen := map[string]bool{}
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		if _, ok := byID[id]; !ok {
			return
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if project != nil {
		for _, id := range project.DocIDs {
			add(id)
		}
	}
	for _, r := range records {
		for _, e := range r.Evidence {
			add(e.DocID)
		}
	}
	out := make([]model.EvidenceMeta, 0, len(ids))
	for _, id := range ids {
		out = append(out, byID[id])
	}
	return out
}
