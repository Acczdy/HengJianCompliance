package assess

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/xuri/excelize/v2"

	"data-security-assessor/internal/model"
)

func Export(records []model.AssessmentRecord, standard *model.Standard, format string) ([]byte, string, string, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	sort.SliceStable(records, func(i, j int) bool {
		if records[i].Clause == records[j].Clause {
			return records[i].IndicatorTitle < records[j].IndicatorTitle
		}
		return records[i].Clause < records[j].Clause
	})
	base := "assessment-records"
	if standard != nil && standard.Name != "" {
		base = standard.Name + "-测评记录"
	}
	switch format {
	case "json":
		b, err := json.MarshalIndent(records, "", "  ")
		return b, "application/json; charset=utf-8", base + ".json", err
	case "csv":
		b, err := exportCSV(records)
		return b, "text/csv; charset=utf-8", base + ".csv", err
	case "md", "markdown":
		b := exportMarkdown(records, standard)
		return b, "text/markdown; charset=utf-8", base + ".md", nil
	case "xlsx":
		b, err := exportXLSX(records, standard)
		return b, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", base + ".xlsx", err
	default:
		return nil, "", "", fmt.Errorf("不支持的导出格式: %s", format)
	}
}

func evidenceText(refs []model.EvidenceRef) string {
	var parts []string
	for _, e := range refs {
		s := strings.TrimSpace(e.Source)
		if e.Location != "" {
			s += "（" + e.Location + "）"
		}
		if e.Quote != "" {
			s += "：" + e.Quote
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "\n")
}

func exportCSV(records []model.AssessmentRecord) ([]byte, error) {
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	w := csv.NewWriter(&buf)
	header := []string{"序号", "标准名称", "条款号", "指标名称", "要求原文", "测评结论", "风险等级", "测评分析", "证据", "差距", "整改建议", "测评记录", "模型", "更新时间"}
	if err := w.Write(header); err != nil {
		return nil, err
	}
	for i, r := range records {
		row := []string{
			fmt.Sprintf("%d", i+1),
			r.StandardName,
			r.Clause,
			r.IndicatorTitle,
			r.Requirement,
			r.Conclusion,
			r.RiskLevel,
			r.Analysis,
			evidenceText(r.Evidence),
			strings.Join(r.Gaps, "；"),
			strings.Join(r.Recommendations, "；"),
			r.RecordText,
			r.Model,
			r.UpdatedAt.Format("2006-01-02 15:04:05"),
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func exportMarkdown(records []model.AssessmentRecord, standard *model.Standard) []byte {
	var b strings.Builder
	title := "数据安全评估测评记录"
	if standard != nil && standard.Name != "" {
		title = standard.Name + " 测评记录"
	}
	fmt.Fprintf(&b, "# %s\n\n", title)
	fmt.Fprintf(&b, "- 生成时间：%s\n", time.Now().Format("2006-01-02 15:04:05"))
	counts := map[string]int{}
	for _, r := range records {
		counts[r.Conclusion]++
	}
	fmt.Fprintf(&b, "- 记录总数：%d（符合 %d / 部分符合 %d / 不符合 %d / 不适用 %d）\n\n",
		len(records), counts["符合"], counts["部分符合"], counts["不符合"], counts["不适用"])
	b.WriteString("| 条款 | 指标 | 结论 | 风险 |\n|---|---|---|---|\n")
	for _, r := range records {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", escapeMD(r.Clause), escapeMD(r.IndicatorTitle), r.Conclusion, r.RiskLevel)
	}
	b.WriteString("\n")
	for i, r := range records {
		fmt.Fprintf(&b, "## %d. %s %s\n\n", i+1, r.Clause, r.IndicatorTitle)
		fmt.Fprintf(&b, "- **测评结论**：%s\n", r.Conclusion)
		fmt.Fprintf(&b, "- **风险等级**：%s\n\n", r.RiskLevel)
		b.WriteString("### 要求原文\n\n")
		b.WriteString(r.Requirement + "\n\n")
		b.WriteString("### 测评记录\n\n")
		b.WriteString(r.RecordText + "\n\n")
		if len(r.Evidence) > 0 {
			b.WriteString("### 证据引用\n\n")
			for _, e := range r.Evidence {
				fmt.Fprintf(&b, "- **%s** %s：%s\n", e.Source, e.Location, e.Quote)
			}
			b.WriteString("\n")
		}
		if len(r.Gaps) > 0 {
			b.WriteString("### 存在问题\n\n")
			for _, g := range r.Gaps {
				b.WriteString("- " + g + "\n")
			}
			b.WriteString("\n")
		}
		if len(r.Recommendations) > 0 {
			b.WriteString("### 整改建议\n\n")
			for _, g := range r.Recommendations {
				b.WriteString("- " + g + "\n")
			}
			b.WriteString("\n")
		}
	}
	return []byte(b.String())
}

func escapeMD(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}

func exportXLSX(records []model.AssessmentRecord, standard *model.Standard) ([]byte, error) {
	f := excelize.NewFile()
	defer f.Close()
	summary := "测评汇总"
	if err := f.SetSheetName("Sheet1", summary); err != nil {
		return nil, err
	}
	title := "数据安全评估测评记录"
	if standard != nil && standard.Name != "" {
		title = standard.Name + " 测评记录"
	}
	_ = f.SetCellValue(summary, "A1", title)
	_ = f.MergeCell(summary, "A1", "F1")
	_ = f.SetCellValue(summary, "A3", "序号")
	_ = f.SetCellValue(summary, "B3", "条款号")
	_ = f.SetCellValue(summary, "C3", "指标名称")
	_ = f.SetCellValue(summary, "D3", "测评结论")
	_ = f.SetCellValue(summary, "E3", "风险等级")
	_ = f.SetCellValue(summary, "F3", "测评分析")
	for i, r := range records {
		row := i + 4
		_ = f.SetCellValue(summary, fmt.Sprintf("A%d", row), i+1)
		_ = f.SetCellValue(summary, fmt.Sprintf("B%d", row), r.Clause)
		_ = f.SetCellValue(summary, fmt.Sprintf("C%d", row), r.IndicatorTitle)
		_ = f.SetCellValue(summary, fmt.Sprintf("D%d", row), r.Conclusion)
		_ = f.SetCellValue(summary, fmt.Sprintf("E%d", row), r.RiskLevel)
		_ = f.SetCellValue(summary, fmt.Sprintf("F%d", row), r.Analysis)
	}
	_ = f.SetColWidth(summary, "A", "A", 6)
	_ = f.SetColWidth(summary, "B", "B", 14)
	_ = f.SetColWidth(summary, "C", "C", 28)
	_ = f.SetColWidth(summary, "D", "D", 12)
	_ = f.SetColWidth(summary, "E", "E", 10)
	_ = f.SetColWidth(summary, "F", "F", 70)
	headerStyle, _ := f.NewStyle(&excelize.Style{
		Font:      &excelize.Font{Bold: true, Color: "FFFFFF"},
		Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"1F4E79"}},
		Alignment: &excelize.Alignment{Horizontal: "center", Vertical: "center"},
	})
	_ = f.SetCellStyle(summary, "A3", "F3", headerStyle)
	_ = f.SetRowHeight(summary, 1, 28)

	detail := "测评记录明细"
	_, _ = f.NewSheet(detail)
	cols := []string{"序号", "标准名称", "条款号", "指标名称", "要求原文", "测评结论", "风险等级", "测评分析", "证据", "存在问题", "整改建议", "测评记录", "模型", "更新时间"}
	for i, c := range cols {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		_ = f.SetCellValue(detail, cell, c)
	}
	_ = f.SetCellStyle(detail, "A1", "N1", headerStyle)
	for i, r := range records {
		row := i + 2
		vals := []any{i + 1, r.StandardName, r.Clause, r.IndicatorTitle, r.Requirement, r.Conclusion, r.RiskLevel, r.Analysis, evidenceText(r.Evidence), strings.Join(r.Gaps, "；"), strings.Join(r.Recommendations, "；"), r.RecordText, r.Model, r.UpdatedAt.Format("2006-01-02 15:04:05")}
		for j, v := range vals {
			cell, _ := excelize.CoordinatesToCellName(j+1, row)
			_ = f.SetCellValue(detail, cell, v)
		}
	}
	widths := map[string]float64{"A": 6, "B": 24, "C": 14, "D": 26, "E": 50, "F": 12, "G": 10, "H": 50, "I": 50, "J": 40, "K": 40, "L": 70, "M": 20, "N": 20}
	for col, w := range widths {
		_ = f.SetColWidth(detail, col, col, w)
	}
	wrapStyle, _ := f.NewStyle(&excelize.Style{Alignment: &excelize.Alignment{WrapText: true, Vertical: "top"}})
	_ = f.SetCellStyle(detail, "A2", "N5000", wrapStyle)
	f.SetActiveSheet(0)
	buf, err := f.WriteToBuffer()
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
