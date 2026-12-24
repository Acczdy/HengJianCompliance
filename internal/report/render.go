package report

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"text/template"
	"time"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/util"
)

var templateFuncs = template.FuncMap{
	"join":       joinFunc,
	"default":    defaultFunc,
	"add":        func(a, b int) int { return a + b },
	"sub":        func(a, b int) int { return a - b },
	"pct":        formatPercent,
	"lower":      strings.ToLower,
	"upper":      strings.ToUpper,
	"indent":     indentFunc,
	"formatDate": formatDateFunc,
	"trim":       strings.TrimSpace,
	"truncate":   func(s string, n int) string { return util.TruncateRunes(s, n) },
}

func joinFunc(sep string, v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case []string:
		return strings.Join(x, sep)
	case []any:
		parts := make([]string, 0, len(x))
		for _, it := range x {
			parts = append(parts, fmt.Sprint(it))
		}
		return strings.Join(parts, sep)
	case string:
		return x
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		parts := make([]string, 0, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			parts = append(parts, fmt.Sprint(rv.Index(i).Interface()))
		}
		return strings.Join(parts, sep)
	}
	return fmt.Sprint(v)
}

func defaultFunc(def, val any) any {
	if isEmptyValue(val) {
		return def
	}
	return val
}

func isEmptyValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.String, reflect.Slice, reflect.Map, reflect.Array:
		return rv.Len() == 0
	case reflect.Bool:
		return !rv.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return rv.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return rv.Float() == 0
	case reflect.Pointer, reflect.Interface:
		return rv.IsNil()
	}
	return false
}

func indentFunc(n int, s string) string {
	if n < 0 {
		n = 0
	}
	prefix := strings.Repeat(" ", n)
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if line == "" {
			continue
		}
		lines[i] = prefix + line
	}
	return strings.Join(lines, "\n")
}

func formatDateFunc(v any) string {
	switch t := v.(type) {
	case time.Time:
		return t.Format("2006-01-02")
	case *time.Time:
		if t == nil {
			return ""
		}
		return t.Format("2006-01-02")
	case string:
		s := strings.TrimSpace(t)
		for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
			if pt, err := time.Parse(layout, s); err == nil {
				return pt.Format("2006-01-02")
			}
		}
		return s
	default:
		return fmt.Sprint(v)
	}
}

func parseReportTemplate(content string) (*template.Template, error) {
	return template.New("report").Funcs(templateFuncs).Option("missingkey=zero").Parse(content)
}

func executeTemplate(content string, data ReportData) (string, error) {
	tpl, err := parseReportTemplate(content)
	if err != nil {
		return "", fmt.Errorf("报告模板解析失败: %v，请检查模板语法", err)
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("报告模板执行失败: %v，请检查模板字段名是否正确", err)
	}
	return buf.String(), nil
}

// ValidateTemplate checks that content is valid Go text/template syntax and
// can be executed against a sample ReportData without runtime errors.
func ValidateTemplate(content string) error {
	if strings.TrimSpace(content) == "" {
		return errors.New("模板内容不能为空")
	}
	tpl, err := parseReportTemplate(content)
	if err != nil {
		return fmt.Errorf("模板语法错误: %v", err)
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, sampleReportData()); err != nil {
		return fmt.Errorf("模板执行错误: %v，请检查模板字段名（如 .Stats.Total、.SummaryTable、.Records）是否正确", err)
	}
	return nil
}

func sampleReportData() ReportData {
	return ReportData{
		Title:                 "示例项目测评报告",
		ProjectName:           "示例项目",
		ProjectDescription:    "示例项目说明",
		StandardName:          "示例标准",
		TemplateName:          "示例模板",
		ReportDate:            "2026-01-01",
		GeneratedAt:           "2026-01-01 12:00:00",
		Stats:                 Stats{Total: 1, Evaluated: 1, Coverage: "100%", Conform: 1, Partial: 0, NonConform: 0, NotApplicable: 0, HighRisk: 0, MediumRisk: 0, LowRisk: 1},
		SummaryTable:          "| 条款 | 指标 | 结论 | 风险等级 |\n| --- | --- | --- | --- |\n| 1.1 | 示例指标 | 符合 | 低 |\n",
		ConclusionStatsTable:  "| 结论 | 数量 | 占比 |\n| --- | --- | --- |\n| 符合 | 1 | 100% |\n",
		RiskTable:             "| 风险等级 | 数量 |\n| --- | --- |\n| 高 | 0 |\n| 中 | 0 |\n| 低 | 1 |\n",
		RecordsOverviewTable:  "| 条款 | 指标 | 结论 | 风险等级 | 分析摘要 |\n| --- | --- | --- | --- | --- |\n| 1.1 | 示例指标 | 符合 | 低 | 示例分析 |\n",
		ExecutiveSummary:      "示例执行摘要。",
		KeyFindings:           "未发现明显不符合项",
		GapSummary:            "无",
		RecommendationSummary: "无",
		EvidenceAppendix:      "未提供证据引用。",
		AllGaps:               []string{},
		AllRecommendations:    []string{},
		Records: []RecordView{{
			Clause:              "1.1",
			IndicatorTitle:      "示例指标",
			Requirement:         "示例要求",
			Conclusion:          "符合",
			RiskLevel:           "低",
			Analysis:            "示例分析",
			RecordText:          "示例测评记录",
			GapsText:            "",
			RecommendationsText: "",
			UpdatedAt:           "2026-01-01 12:00:00",
			Evidence: []model.EvidenceRef{{
				Ref: "E1", Source: "制度.docx", Location: "第1页", Quote: "示例原文", Supports: "示例指标",
			}},
		}},
		Evidence: []EvidenceView{{
			Clause: "1.1", IndicatorTitle: "示例指标", Ref: "E1",
			Source: "制度.docx", Location: "第1页", Quote: "示例原文", Supports: "示例指标",
		}},
	}
}
