package report

import (
	"errors"
	"strings"
	"testing"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

func setupTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := SeedTemplates(st); err != nil {
		t.Fatalf("SeedTemplates: %v", err)
	}
	return st
}

func TestSeedTemplates(t *testing.T) {
	st := setupTestStore(t)
	list, err := st.ListReportTemplates()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 14 {
		t.Fatalf("seeded %d templates, want 14", len(list))
	}
	want := []string{TemplateStandardID, TemplateDJBHID, TemplateBriefID,
		"builtin-report-djbh-level1", "builtin-report-djbh-level2", "builtin-report-djbh-level3",
		"builtin-report-gbt45577", "builtin-report-gbt43697", "builtin-report-gbt39786",
		"builtin-report-pipl", "builtin-report-pipl-audit", "builtin-report-data-security-law",
		"builtin-report-cybersecurity-law", "builtin-report-crossborder"}
	for i, id := range want {
		if list[i].ID != id {
			t.Errorf("template[%d] = %s, want %s (insertion order)", i, list[i].ID, id)
		}
		if !list[i].Builtin {
			t.Errorf("template %s not builtin", id)
		}
		if strings.TrimSpace(list[i].Content) == "" {
			t.Errorf("template %s has empty content", id)
		}
	}
	// Idempotent seed keeps user edits.
	svc := NewService(st)
	edited := "custom {{.Title}}"
	if _, err := svc.UpdateTemplate(TemplateBriefID, nil, nil, &edited); err != nil {
		t.Fatalf("UpdateTemplate: %v", err)
	}
	if err := SeedTemplates(st); err != nil {
		t.Fatalf("second SeedTemplates: %v", err)
	}
	list2, _ := st.ListReportTemplates()
	if len(list2) != 14 {
		t.Fatalf("after second seed got %d templates", len(list2))
	}
	tpl, err := st.GetReportTemplate(TemplateBriefID)
	if err != nil {
		t.Fatal(err)
	}
	if tpl.Content != edited || !tpl.Builtin {
		t.Fatalf("seed overwrote edited builtin template: content=%q builtin=%v", tpl.Content, tpl.Builtin)
	}
}

func setupTestData(t *testing.T, st *store.Store) (*model.Project, *model.Standard) {
	t.Helper()
	std := &model.Standard{
		StandardMeta: model.StandardMeta{ID: "std-test", Name: "测试标准"},
		Indicators: []model.Indicator{
			{ID: "ind-a", Clause: "1.1", Title: "指标A", Requirement: "要求A"},
			{ID: "ind-b", Clause: "1.2", Title: "指标B", Requirement: "要求B"},
		},
	}
	if err := st.SaveStandard(std); err != nil {
		t.Fatal(err)
	}
	proj := &model.Project{Name: "测试项目", Description: "项目说明", StandardID: "std-test", StandardName: "测试标准"}
	if err := st.SaveProject(proj); err != nil {
		t.Fatal(err)
	}
	// Save in reverse indicator order to verify sorting.
	recs := []*model.AssessmentRecord{
		{
			ProjectID: proj.ID, ProjectName: proj.Name, StandardID: std.ID, StandardName: std.Name,
			IndicatorID: "ind-b", IndicatorTitle: "指标B", Clause: "1.2", Requirement: "要求B",
			Conclusion: "不符合", RiskLevel: "高", Analysis: "缺少制度\n第二行 | 管道",
			Evidence:        []model.EvidenceRef{{Source: "制度.docx", Location: "第2页", Quote: "原文|摘录", Supports: "指标B"}},
			Gaps:            []string{"缺少制度"},
			Recommendations: []string{"建立制度"},
			RecordText:      "指标B测评记录",
		},
		{
			ProjectID: proj.ID, ProjectName: proj.Name, StandardID: std.ID, StandardName: std.Name,
			IndicatorID: "ind-a", IndicatorTitle: "指标A", Clause: "1.1", Requirement: "要求A",
			Conclusion: "符合", RiskLevel: "低", Analysis: "满足要求",
			RecordText: "指标A测评记录",
		},
	}
	for _, r := range recs {
		if err := st.SaveRecord(r); err != nil {
			t.Fatal(err)
		}
	}
	return proj, std
}

func TestGenerateProjectReport(t *testing.T) {
	st := setupTestStore(t)
	proj, _ := setupTestData(t, st)
	svc := NewService(st)

	rpt, err := svc.Generate(GenerateReportRequest{ProjectID: proj.ID})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if rpt.Title != "测试项目测评报告" {
		t.Errorf("title = %q", rpt.Title)
	}
	if rpt.RecordCount != 2 {
		t.Errorf("record count = %d, want 2", rpt.RecordCount)
	}
	if rpt.TemplateID != TemplateStandardID {
		t.Errorf("template = %q, want default", rpt.TemplateID)
	}
	if rpt.RecordsByConclusion["符合"] != 1 || rpt.RecordsByConclusion["不符合"] != 1 {
		t.Errorf("conclusion counts = %v", rpt.RecordsByConclusion)
	}
	if rpt.RiskCounts["高"] != 1 || rpt.RiskCounts["低"] != 1 {
		t.Errorf("risk counts = %v", rpt.RiskCounts)
	}
	for _, want := range []string{"# 测试项目测评报告", "一、执行摘要", "二、结论统计", "三、风险统计", "四、指标汇总", "五、主要问题", "六、差距汇总", "七、整改建议", "八、分项测评记录", "九、证据索引", "指标A", "指标B", "缺少制度", "建立制度", "E1"} {
		if !strings.Contains(rpt.Content, want) {
			t.Errorf("report content missing %q", want)
		}
	}
	// Indicator order: ind-a (1.1) must come before ind-b (1.2).
	if strings.Index(rpt.Content, "### 1.1 指标A") > strings.Index(rpt.Content, "### 1.2 指标B") {
		t.Errorf("records not sorted by standard indicator order")
	}
	// Pipe characters and newlines must be escaped inside Markdown tables.
	recs, _ := st.ListRecords()
	sortRecordsByStandard(recs, &model.Standard{
		StandardMeta: model.StandardMeta{ID: "std-test", Name: "测试标准"},
		Indicators: []model.Indicator{
			{ID: "ind-a", Clause: "1.1", Title: "指标A"},
			{ID: "ind-b", Clause: "1.2", Title: "指标B"},
		},
	})
	data := buildReportData(buildInput{StandardName: "测试标准", Records: recs})
	if !strings.Contains(data.RecordsOverviewTable, `缺少制度 第二行 \| 管道`) {
		t.Errorf("table pipe/newline escaping missing in overview table:\n%s", data.RecordsOverviewTable)
	}
	if len(rpt.RecordIDs) != 2 {
		t.Errorf("record ids = %v", rpt.RecordIDs)
	}

	// List includes saved report.
	list, err := svc.ListReports()
	if err != nil || len(list) != 1 || list[0].ID != rpt.ID {
		t.Fatalf("ListReports = %v, %v", list, err)
	}
}

func TestGenerateAllBuiltinTemplates(t *testing.T) {
	st := setupTestStore(t)
	proj, _ := setupTestData(t, st)
	svc := NewService(st)
	for _, tplID := range []string{TemplateStandardID, TemplateDJBHID, TemplateBriefID} {
		rpt, err := svc.Generate(GenerateReportRequest{ProjectID: proj.ID, TemplateID: tplID})
		if err != nil {
			t.Fatalf("Generate(%s): %v", tplID, err)
		}
		if strings.TrimSpace(rpt.Content) == "" {
			t.Errorf("Generate(%s) produced empty content", tplID)
		}
		if rpt.TemplateID != tplID {
			t.Errorf("template id = %s, want %s", rpt.TemplateID, tplID)
		}
	}
	// HTML export renders markdown tables.
	rpt, err := svc.Generate(GenerateReportRequest{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	html, err := RenderHTML(rpt.Title, rpt.Content)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	s := string(html)
	if !strings.Contains(s, "<table>") || !strings.Contains(s, "测试项目测评报告") || !strings.Contains(s, "@page") {
		t.Errorf("HTML output looks wrong")
	}
}

func TestGenerateAdHocAndErrors(t *testing.T) {
	st := setupTestStore(t)
	setupTestData(t, st)
	svc := NewService(st)

	if _, err := svc.Generate(GenerateReportRequest{ProjectID: "no-such"}); err == nil {
		t.Errorf("expected error for missing project")
	}
	if _, err := svc.Generate(GenerateReportRequest{ProjectID: ""}); err == nil {
		t.Errorf("expected error when neither project nor standard given")
	}
	// Ad-hoc record without project for std-test.
	if err := st.SaveRecord(&model.AssessmentRecord{
		StandardID: "std-test", StandardName: "测试标准", IndicatorID: "ind-a",
		IndicatorTitle: "指标A", Clause: "1.1", Conclusion: "部分符合", RiskLevel: "中", Analysis: "ad-hoc",
	}); err != nil {
		t.Fatal(err)
	}
	rpt, err := svc.Generate(GenerateReportRequest{StandardID: "std-test", TemplateID: TemplateBriefID})
	if err != nil {
		t.Fatalf("ad-hoc Generate: %v", err)
	}
	if rpt.RecordCount != 1 || rpt.ProjectID != "" || rpt.StandardName != "测试标准" {
		t.Errorf("ad-hoc report = %+v", rpt)
	}
	if rpt.Title != "测试标准测评报告" {
		t.Errorf("ad-hoc title = %q", rpt.Title)
	}
	if _, err := svc.Generate(GenerateReportRequest{StandardID: "std-none"}); err == nil || !strings.Contains(err.Error(), "没有可汇总的测评记录") {
		t.Errorf("expected no-records error, got %v", err)
	}
	if _, err := svc.Generate(GenerateReportRequest{StandardID: "std-test", TemplateID: "no-such"}); err == nil {
		t.Errorf("expected missing template error")
	}
}

func TestTemplateAndReportCRUD(t *testing.T) {
	st := setupTestStore(t)
	proj, _ := setupTestData(t, st)
	svc := NewService(st)

	if err := ValidateTemplate("{{.Title}}"); err != nil {
		t.Errorf("ValidateTemplate valid: %v", err)
	}
	if err := ValidateTemplate("{{if}}"); err == nil {
		t.Errorf("ValidateTemplate expected syntax error")
	}
	if err := ValidateTemplate("{{.DoesNotExist}}"); err == nil {
		t.Errorf("ValidateTemplate expected execution error")
	}
	if _, err := svc.CreateTemplate("", "", "{{.Title}}"); err == nil {
		t.Errorf("expected error for empty template name")
	}
	if _, err := svc.CreateTemplate("坏模板", "", "{{.DoesNotExist}}"); err == nil {
		t.Errorf("expected error for invalid template content")
	}
	tpl, err := svc.CreateTemplate("自定义", "说明", "# {{.Title}}\n{{.ExecutiveSummary}}")
	if err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}
	if tpl.ID == "" || !strings.HasPrefix(tpl.ID, "rtpl-") || tpl.Builtin {
		t.Errorf("created template = %+v", tpl)
	}
	if err := svc.DeleteTemplate(TemplateStandardID); !errors.Is(err, ErrTemplateBuiltin) {
		t.Errorf("DeleteTemplate builtin err = %v, want ErrTemplateBuiltin", err)
	}
	// Editing builtin content is allowed and preserves Builtin flag.
	newContent := "# 修改 {{.Title}}"
	upd, err := svc.UpdateTemplate(TemplateStandardID, nil, nil, &newContent)
	if err != nil {
		t.Fatalf("UpdateTemplate builtin: %v", err)
	}
	if upd.Content != newContent || !upd.Builtin {
		t.Errorf("updated builtin = %+v", upd)
	}
	// Generate with custom template.
	rpt, err := svc.Generate(GenerateReportRequest{ProjectID: proj.ID, TemplateID: tpl.ID, Title: "自定义标题", ReportDate: "2026-02-03"})
	if err != nil {
		t.Fatalf("Generate custom: %v", err)
	}
	if !strings.HasPrefix(rpt.Content, "# 自定义标题") || rpt.Title != "自定义标题" {
		t.Errorf("custom report content/title wrong: %q / %q", rpt.Title, rpt.Content)
	}
	// Update report.
	newTitle := "更新后的标题"
	newBody := "# 新内容"
	ur, err := svc.UpdateReport(rpt.ID, &newTitle, &newBody)
	if err != nil {
		t.Fatalf("UpdateReport: %v", err)
	}
	if ur.Title != newTitle || ur.Content != newBody {
		t.Errorf("updated report = %+v", ur)
	}
	if err := svc.DeleteTemplate(tpl.ID); err != nil {
		t.Errorf("DeleteTemplate custom: %v", err)
	}
	if err := svc.DeleteReport(rpt.ID); err != nil {
		t.Errorf("DeleteReport: %v", err)
	}
	if _, err := svc.GetReport(rpt.ID); !errors.Is(err, ErrReportNotFound) {
		t.Errorf("GetReport after delete err = %v", err)
	}

	// Deleting a project removes its reports.
	rpt2, err := svc.Generate(GenerateReportRequest{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteProject(proj.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetReport(rpt2.ID); err == nil {
		t.Errorf("report still exists after project deletion")
	}
}
