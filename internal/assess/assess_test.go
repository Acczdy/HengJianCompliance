package assess

import (
	"strings"
	"testing"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
)

func TestRuleExtractNumberedClauses(t *testing.T) {
	text := `8.1.4.1 应建立数据分类分级管理制度，明确数据分类分级的方法、流程和审批机制。
8.1.4.2 应对重要数据进行标识，并采取加密、访问控制等保护措施。
（三）应每年至少开展一次数据安全风险评估，并保留评估报告。`
	inds := RuleExtract(text)
	if len(inds) != 3 {
		t.Fatalf("got %d indicators, want 3: %#v", len(inds), inds)
	}
	if inds[0].Clause != "8.1.4.1" {
		t.Fatalf("clause = %q", inds[0].Clause)
	}
	if !strings.Contains(inds[1].Requirement, "重要数据") {
		t.Fatalf("unexpected requirement: %q", inds[1].Requirement)
	}
}

func TestRuleExtractTable(t *testing.T) {
	text := "条款号\t指标名称\t要求内容\t测评方法\t核查证据\n5.1\t分类分级\t应建立数据分类分级制度\t文档查验\t制度文件\n5.2\t访问控制\t应对重要数据实施访问控制\t配置核查\t权限配置"
	inds := RuleExtract(text)
	if len(inds) != 2 {
		t.Fatalf("got %d, want 2: %#v", len(inds), inds)
	}
	if inds[0].Title != "分类分级" || inds[0].TestMethod != "文档查验" {
		t.Fatalf("unexpected indicator: %#v", inds[0])
	}
}

func TestParseJSONObjectAndArray(t *testing.T) {
	raw := "```json\n{\"conclusion\":\"符合\",\"evidence\":[]}\n```"
	span, err := ParseJSONObject(raw)
	if err != nil || !strings.Contains(string(span), "符合") {
		t.Fatalf("parse object failed: %v %s", err, span)
	}
	arrRaw := "说明文字\n[{\"clause\":\"1.1\",\"requirement\":\"应建立制度\"}]"
	arr, err := ParseJSONArray(arrRaw)
	if err != nil || !strings.Contains(string(arr), "1.1") {
		t.Fatalf("parse array failed: %v %s", err, arr)
	}
}

func TestNormalizeConclusion(t *testing.T) {
	cases := map[string]string{
		"符合要求": "符合", "基本符合": "部分符合", "不满足": "不符合", "不涉及": "不适用", "未知": "",
	}
	for in, want := range cases {
		if got := normalizeConclusion(in); got != want {
			t.Errorf("normalizeConclusion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFillFromModelResponseResolvesEvidence(t *testing.T) {
	hits := []retrieval.Hit{{
		DocID: "doc-1", DocName: "分类分级制度", ChunkIndex: 2,
		Text: "公司已建立数据分类分级管理制度，明确审批流程。",
	}}
	rec := &model.AssessmentRecord{StandardID: "std-1", IndicatorID: "ind-1", Clause: "5.1", IndicatorTitle: "分类分级", Requirement: "应建立分类分级制度"}
	raw := `{"conclusion":"符合","confidence":0.9,"analysis":"制度覆盖要求","evidence":[{"ref":"E1","quote":"公司已建立数据分类分级管理制度"}],"gaps":[],"recommendations":["持续更新"],"record":"### 测评记录\n符合"}`
	fillFromModelResponse(rec, raw, hits)
	if rec.Conclusion != "符合" {
		t.Fatalf("conclusion = %q", rec.Conclusion)
	}
	if len(rec.Evidence) != 1 || rec.Evidence[0].DocID != "doc-1" || rec.Evidence[0].ChunkIndex != 2 {
		t.Fatalf("evidence not resolved: %#v", rec.Evidence)
	}
	if rec.Evidence[0].Location != "片段#3" {
		t.Fatalf("location = %q", rec.Evidence[0].Location)
	}
}

func TestFillFromModelResponseFallback(t *testing.T) {
	rec := &model.AssessmentRecord{Requirement: "x"}
	fillFromModelResponse(rec, "not json at all", nil)
	if rec.Conclusion != "部分符合" || rec.RecordText == "" {
		t.Fatalf("unexpected fallback: %#v", rec)
	}
}
