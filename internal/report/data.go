package report

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/util"
)

// Stats summarizes assessment conclusion and risk counts for the overall report.
type Stats struct {
	Total         int
	Evaluated     int
	Coverage      string
	Conform       int
	Partial       int
	NonConform    int
	NotApplicable int
	HighRisk      int
	MediumRisk    int
	LowRisk       int
}

// RecordView is the template-facing view of one assessment record.
type RecordView struct {
	Clause              string
	IndicatorTitle      string
	Requirement         string
	Conclusion          string
	RiskLevel           string
	Analysis            string
	RecordText          string
	GapsText            string
	RecommendationsText string
	UpdatedAt           string
	Evidence            []model.EvidenceRef
}

// EvidenceView is the template-facing view of one evidence reference.
type EvidenceView struct {
	Clause         string
	IndicatorTitle string
	Ref            string
	Source         string
	Location       string
	Quote          string
	Supports       string
}

// MaterialView is the template-facing view of one uploaded material document.
type MaterialView struct {
	Name       string
	Filename   string
	Type       string
	Source     string
	SourceRaw  string
	ProjectID  string
	SessionID  string
	Chars      int
	ChunkCount int
	Preview    string
}

// ReportData is the data passed to report templates. All table and narrative
// fields are Markdown strings.
type ReportData struct {
	Title                 string
	ProjectName           string
	ProjectDescription    string
	StandardName          string
	TemplateName          string
	ReportDate            string
	GeneratedAt           string
	Stats                 Stats
	SummaryTable          string
	ConclusionStatsTable  string
	RiskTable             string
	RecordsOverviewTable  string
	ExecutiveSummary      string
	KeyFindings           string
	GapSummary            string
	RecommendationSummary string
	EvidenceAppendix      string
	MaterialsTable        string
	MaterialCount         int
	Records               []RecordView
	Evidence              []EvidenceView
	Materials             []MaterialView
	AllGaps               []string
	AllRecommendations    []string
}

type buildInput struct {
	Title              string
	ProjectName        string
	ProjectDescription string
	StandardName       string
	TemplateName       string
	ReportDate         string
	GeneratedAt        string
	Standard           *model.Standard
	Records            []model.AssessmentRecord
	Materials          []model.EvidenceMeta
}

func buildReportData(in buildInput) ReportData {
	records := in.Records

	conclusionCounts := map[string]int{"符合": 0, "部分符合": 0, "不符合": 0, "不适用": 0}
	riskCounts := map[string]int{"高": 0, "中": 0, "低": 0}
	for _, r := range records {
		c := strings.TrimSpace(r.Conclusion)
		if c == "" {
			conclusionCounts["未评估"]++
		} else {
			conclusionCounts[c]++
		}
		if k := riskKey(r.RiskLevel); k != "" {
			riskCounts[k]++
		}
	}

	evaluated := len(records)
	total := len(records)
	if in.Standard != nil && len(in.Standard.Indicators) > 0 {
		total = len(in.Standard.Indicators)
	}

	stats := Stats{
		Total:         total,
		Evaluated:     evaluated,
		Coverage:      formatPercent(evaluated, total),
		Conform:       conclusionCounts["符合"],
		Partial:       conclusionCounts["部分符合"],
		NonConform:    conclusionCounts["不符合"],
		NotApplicable: conclusionCounts["不适用"],
		HighRisk:      riskCounts["高"],
		MediumRisk:    riskCounts["中"],
		LowRisk:       riskCounts["低"],
	}

	views := make([]RecordView, 0, len(records))
	evidenceViews := make([]EvidenceView, 0)
	allGaps := make([]string, 0)
	allRecs := make([]string, 0)
	seq := 0
	for _, r := range records {
		evRefs := make([]model.EvidenceRef, 0, len(r.Evidence))
		for _, e := range r.Evidence {
			seq++
			ref := strings.TrimSpace(e.Ref)
			if ref == "" {
				ref = fmt.Sprintf("E%d", seq)
			}
			ec := e
			ec.Ref = ref
			evRefs = append(evRefs, ec)
			evidenceViews = append(evidenceViews, EvidenceView{
				Clause:         strings.TrimSpace(r.Clause),
				IndicatorTitle: strings.TrimSpace(r.IndicatorTitle),
				Ref:            ref,
				Source:         strings.TrimSpace(e.Source),
				Location:       strings.TrimSpace(e.Location),
				Quote:          strings.TrimSpace(e.Quote),
				Supports:       strings.TrimSpace(e.Supports),
			})
		}
		gaps := cleanItems(r.Gaps)
		recs := cleanItems(r.Recommendations)
		allGaps = append(allGaps, gaps...)
		allRecs = append(allRecs, recs...)
		views = append(views, RecordView{
			Clause:              strings.TrimSpace(r.Clause),
			IndicatorTitle:      strings.TrimSpace(r.IndicatorTitle),
			Requirement:         strings.TrimSpace(r.Requirement),
			Conclusion:          conclusionLabel(r.Conclusion),
			RiskLevel:           riskLabel(r.RiskLevel),
			Analysis:            strings.TrimSpace(r.Analysis),
			RecordText:          strings.TrimSpace(r.RecordText),
			GapsText:            strings.Join(gaps, "\n"),
			RecommendationsText: strings.Join(recs, "\n"),
			UpdatedAt:           r.UpdatedAt.Format("2006-01-02 15:04:05"),
			Evidence:            evRefs,
		})
	}

	allGaps = uniqueStrings(allGaps)
	allRecs = uniqueStrings(allRecs)

	materials := make([]MaterialView, 0, len(in.Materials))
	for _, m := range in.Materials {
		materials = append(materials, MaterialView{
			Name:       strings.TrimSpace(m.Name),
			Filename:   strings.TrimSpace(m.Filename),
			Type:       strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(m.Type), ".")),
			Source:     materialSourceLabel(m.Source),
			SourceRaw:  strings.TrimSpace(m.Source),
			ProjectID:  strings.TrimSpace(m.ProjectID),
			SessionID:  strings.TrimSpace(m.SessionID),
			Chars:      m.Chars,
			ChunkCount: m.ChunkCount,
			Preview:    strings.TrimSpace(m.Preview),
		})
	}

	data := ReportData{
		Title:                 in.Title,
		ProjectName:           in.ProjectName,
		ProjectDescription:    in.ProjectDescription,
		StandardName:          in.StandardName,
		TemplateName:          in.TemplateName,
		ReportDate:            in.ReportDate,
		GeneratedAt:           in.GeneratedAt,
		Stats:                 stats,
		SummaryTable:          buildSummaryTable(views),
		ConclusionStatsTable:  buildConclusionStatsTable(conclusionCounts, evaluated),
		RiskTable:             buildRiskTable(riskCounts),
		RecordsOverviewTable:  buildRecordsOverviewTable(views),
		ExecutiveSummary:      buildExecutiveSummary(in.StandardName, stats, conclusionCounts, riskCounts, len(materials)),
		KeyFindings:           buildKeyFindings(records),
		GapSummary:            bulletList(allGaps, "无"),
		RecommendationSummary: bulletList(allRecs, "无"),
		EvidenceAppendix:      buildEvidenceAppendix(evidenceViews),
		MaterialsTable:        buildMaterialsTable(materials),
		MaterialCount:         len(materials),
		Records:               views,
		Evidence:              evidenceViews,
		Materials:             materials,
		AllGaps:               allGaps,
		AllRecommendations:    allRecs,
	}
	return data
}

func materialSourceLabel(raw string) string {
	switch strings.TrimSpace(raw) {
	case "chat":
		return "对话上传"
	case "project":
		return "项目上传"
	case "material_library":
		return "材料库"
	case "":
		return "未标注来源"
	default:
		return raw
	}
}

func buildExecutiveSummary(standardName string, stats Stats, conclusionCounts, riskCounts map[string]int, materialCount int) string {
	name := strings.TrimSpace(standardName)
	if name == "" {
		name = "相关标准"
	}
	var b strings.Builder
	if materialCount > 0 {
		fmt.Fprintf(&b, "本次评估依据《%s》，基于 %d 份材料，共评估 %d 项指标，已形成 %d 条测评记录。", name, materialCount, stats.Total, stats.Evaluated)
	} else {
		fmt.Fprintf(&b, "本次评估依据《%s》，未提供材料，共评估 %d 项指标，已形成 %d 条测评记录。", name, stats.Total, stats.Evaluated)
	}
	fmt.Fprintf(&b, "结论分布：符合 %d 项、部分符合 %d 项、不符合 %d 项、不适用 %d 项；风险分布：高风险 %d 项、中风险 %d 项、低风险 %d 项。",
		conclusionCounts["符合"], conclusionCounts["部分符合"], conclusionCounts["不符合"], conclusionCounts["不适用"],
		riskCounts["高"], riskCounts["中"], riskCounts["低"])
	if stats.Total > stats.Evaluated {
		fmt.Fprintf(&b, "尚有 %d 项指标未形成测评记录，建议补充评估。", stats.Total-stats.Evaluated)
	}
	switch {
	case stats.NonConform > 0 || stats.HighRisk > 0:
		b.WriteString("综合判断：存在不符合项或高风险项，建议优先整改并复评。")
	case stats.Partial > 0 || stats.MediumRisk > 0:
		b.WriteString("综合判断：总体基本符合，但仍存在部分符合项，建议对薄弱环节进行完善。")
	case stats.Conform > 0:
		b.WriteString("综合判断：已评估指标总体符合要求。")
	default:
		b.WriteString("综合判断：现有记录以不适用为主，建议结合实际业务补充评估。")
	}
	return b.String()
}

func buildSummaryTable(views []RecordView) string {
	var b strings.Builder
	b.WriteString("| 条款 | 指标 | 结论 | 风险等级 |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, v := range views {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
			mdCell(v.Clause), mdCell(v.IndicatorTitle), mdCell(v.Conclusion), mdCell(v.RiskLevel))
	}
	return b.String()
}

func buildConclusionStatsTable(counts map[string]int, evaluated int) string {
	var b strings.Builder
	b.WriteString("| 结论 | 数量 | 占比 |\n")
	b.WriteString("| --- | --- | --- |\n")
	for _, key := range []string{"符合", "部分符合", "不符合", "不适用"} {
		n := counts[key]
		fmt.Fprintf(&b, "| %s | %d | %s |\n", key, n, formatPercent(n, evaluated))
	}
	return b.String()
}

func buildRiskTable(counts map[string]int) string {
	var b strings.Builder
	b.WriteString("| 风险等级 | 数量 |\n")
	b.WriteString("| --- | --- |\n")
	for _, key := range []string{"高", "中", "低"} {
		fmt.Fprintf(&b, "| %s | %d |\n", key, counts[key])
	}
	return b.String()
}

func buildRecordsOverviewTable(views []RecordView) string {
	var b strings.Builder
	b.WriteString("| 条款 | 指标 | 结论 | 风险等级 | 分析摘要 |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, v := range views {
		summary := flattenText(v.Analysis, 120)
		if summary == "" {
			summary = "-"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			mdCell(v.Clause), mdCell(v.IndicatorTitle), mdCell(v.Conclusion), mdCell(v.RiskLevel), mdCell(summary))
	}
	return b.String()
}

func buildKeyFindings(records []model.AssessmentRecord) string {
	var items []string
	for _, r := range records {
		c := strings.TrimSpace(r.Conclusion)
		risk := riskKey(r.RiskLevel)
		if c != "不符合" && c != "部分符合" && risk != "高" {
			continue
		}
		clause := strings.TrimSpace(r.Clause)
		title := strings.TrimSpace(r.IndicatorTitle)
		label := strings.TrimSpace(clause + " " + title)
		if label == "" {
			label = "未知指标"
		}
		line := fmt.Sprintf("- **%s**：测评结论 %s，风险等级 %s", label, conclusionLabel(r.Conclusion), riskLabel(r.RiskLevel))
		if analysis := flattenText(r.Analysis, 240); analysis != "" {
			line += "。" + analysis
		} else {
			line += "。"
		}
		items = append(items, line)
	}
	if len(items) == 0 {
		return "未发现明显不符合项"
	}
	return strings.Join(items, "\n")
}

func buildMaterialsTable(ms []MaterialView) string {
	if len(ms) == 0 {
		return "未提供材料。\n"
	}
	var b strings.Builder
	b.WriteString("| 序号 | 材料名称 | 类型 | 字数 | 片段数 | 来源 |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for i, m := range ms {
		fmt.Fprintf(&b, "| %d | %s | %s | %d | %d | %s |\n",
			i+1, mdCell(defaultString(m.Name, m.Filename)), mdCell(defaultString(m.Type, "-")), m.Chars, m.ChunkCount, mdCell(defaultString(m.Source, "-")))
	}
	return b.String()
}

func buildEvidenceAppendix(evs []EvidenceView) string {
	if len(evs) == 0 {
		return "未提供证据引用。"
	}
	var b strings.Builder
	b.WriteString("| 编号 | 所属指标 | 来源文件 | 位置 | 原文摘录 | 支撑测评点 |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for _, e := range evs {
		ind := strings.TrimSpace(strings.TrimSpace(e.Clause) + " " + strings.TrimSpace(e.IndicatorTitle))
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
			mdCell(defaultString(e.Ref, "-")),
			mdCell(defaultString(ind, "-")),
			mdCell(defaultString(e.Source, "-")),
			mdCell(defaultString(e.Location, "-")),
			mdCell(defaultString(flattenText(e.Quote, 300), "-")),
			mdCell(defaultString(e.Supports, "-")),
		)
	}
	return b.String()
}

func formatPercent(part, total int) string {
	if total <= 0 {
		return "0%"
	}
	p := float64(part) * 100 / float64(total)
	rounded := math.Round(p*10) / 10
	s := strconv.FormatFloat(rounded, 'f', 1, 64)
	s = strings.TrimSuffix(s, ".0")
	return s + "%"
}

func riskKey(level string) string {
	s := strings.TrimSpace(level)
	switch {
	case s == "":
		return ""
	case strings.HasPrefix(s, "高") || strings.EqualFold(s, "high"):
		return "高"
	case strings.HasPrefix(s, "中") || strings.EqualFold(s, "medium") || strings.EqualFold(s, "mid"):
		return "中"
	case strings.HasPrefix(s, "低") || strings.EqualFold(s, "low"):
		return "低"
	default:
		return ""
	}
}

func riskLabel(level string) string {
	s := strings.TrimSpace(level)
	if s == "" {
		return "-"
	}
	return s
}

func conclusionLabel(c string) string {
	s := strings.TrimSpace(c)
	if s == "" {
		return "未评估"
	}
	return s
}

func cleanItems(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		out = append(out, s)
	}
	return out
}

func uniqueStrings(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		s := strings.TrimSpace(item)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func bulletList(items []string, fallback string) string {
	if len(items) == 0 {
		return fallback
	}
	var b strings.Builder
	for _, item := range items {
		line := flattenText(item, 0)
		if line == "" {
			continue
		}
		b.WriteString("- ")
		b.WriteString(line)
		b.WriteString("\n")
	}
	out := strings.TrimRight(b.String(), "\n")
	if out == "" {
		return fallback
	}
	return out
}

func mdCell(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.TrimSpace(s)
}

func flattenText(s string, max int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.Join(strings.Fields(s), " ")
	if max > 0 {
		s = util.TruncateRunes(s, max)
	}
	return s
}

func defaultString(s, def string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	return s
}
