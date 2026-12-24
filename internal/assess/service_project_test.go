package assess

import (
	"context"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/store"
)

type stubLLM struct{ text string }

func (s stubLLM) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(s.text)}}, "end_turn", llm.Usage{}, nil
}

func (s stubLLM) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestGenerateWithProviderProjectAndTemplate(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	std := &model.Standard{
		StandardMeta: model.StandardMeta{ID: "std-t", Name: "测试标准"},
		Text:         "测试标准",
		Indicators: []model.Indicator{{
			ID: "ind-1", StandardID: "std-t", Clause: "5.1", Title: "分类分级",
			Requirement: "应建立数据分类分级管理制度。",
		}},
	}
	if err := st.SaveStandard(std); err != nil {
		t.Fatal(err)
	}
	doc := &model.EvidenceDoc{
		EvidenceMeta: model.EvidenceMeta{ID: "doc-1", Name: "分类分级制度", Filename: "a.md", Type: "md"},
		Text:         "公司已建立数据分类分级管理制度，明确审批流程。",
		Chunks:       retrieval.ChunkText("公司已建立数据分类分级管理制度，明确审批流程。", 200, 20),
	}
	if err := st.SaveEvidence(doc); err != nil {
		t.Fatal(err)
	}
	projA := &model.Project{ID: "proj-a", Name: "项目A", StandardID: "std-t", DocIDs: []string{"doc-1"}}
	projB := &model.Project{ID: "proj-b", Name: "项目B", StandardID: "std-t", DocIDs: []string{"doc-1"}}
	if err := st.SaveProject(projA); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveProject(projB); err != nil {
		t.Fatal(err)
	}
	retr := retrieval.New(st)
	svc := New(st, retr, nil)
	prov := stubLLM{text: `{"conclusion":"符合","analysis":"制度已建立","evidence":[{"ref":"E1","quote":"公司已建立数据分类分级管理制度"}],"record":"没有按模板的简短记录"}`}
	pc := model.ProviderConfig{Model: "stub", Name: "stub-provider"}

	rec, err := svc.GenerateWithProvider(context.Background(), prov, pc, GenerateRequest{
		ProjectID: "proj-a", StandardID: "std-t", IndicatorID: "ind-1",
	})
	if err != nil {
		t.Fatalf("GenerateWithProvider: %v", err)
	}
	if rec.ProjectID != "proj-a" || rec.ProjectName != "项目A" {
		t.Fatalf("project not recorded: %#v", rec)
	}
	for _, sec := range requiredRecordSections {
		if !strings.Contains(rec.RecordText, sec) {
			t.Errorf("record missing section %s", sec)
		}
	}
	if !strings.Contains(rec.RecordText, "- 所属项目：项目A") {
		t.Errorf("record missing project line: %s", rec.RecordText)
	}
	rec2, err := svc.GenerateWithProvider(context.Background(), prov, pc, GenerateRequest{
		ProjectID: "proj-b", StandardID: "std-t", IndicatorID: "ind-1",
	})
	if err != nil {
		t.Fatalf("GenerateWithProvider project B: %v", err)
	}
	if rec2.ID == rec.ID {
		t.Fatalf("same indicator in different projects reused record id")
	}
	if rec2.ProjectID != "proj-b" || rec2.ProjectName != "项目B" {
		t.Fatalf("project B not recorded: %#v", rec2)
	}
	recs, _ := st.ListRecords()
	if len(recs) != 2 {
		t.Fatalf("records = %d, want 2", len(recs))
	}
}

func TestGenerateBatchOnlyMissingProjectScoped(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	std := &model.Standard{
		StandardMeta: model.StandardMeta{ID: "std-b", Name: "批量标准"},
		Text:         "批量标准",
		Indicators: []model.Indicator{
			{ID: "ind-1", StandardID: "std-b", Clause: "1.1", Title: "指标一", Requirement: "应建立制度一。"},
			{ID: "ind-2", StandardID: "std-b", Clause: "1.2", Title: "指标二", Requirement: "应建立制度二。"},
		},
	}
	if err := st.SaveStandard(std); err != nil {
		t.Fatal(err)
	}
	doc := &model.EvidenceDoc{
		EvidenceMeta: model.EvidenceMeta{ID: "doc-b", Name: "制度", Filename: "b.md", Type: "md"},
		Text:         "公司已建立制度一和制度二，明确审批流程。",
		Chunks:       retrieval.ChunkText("公司已建立制度一和制度二，明确审批流程。", 200, 20),
	}
	if err := st.SaveEvidence(doc); err != nil {
		t.Fatal(err)
	}
	proj := &model.Project{ID: "proj-b", Name: "批量项目", StandardID: "std-b", DocIDs: []string{"doc-b"}}
	if err := st.SaveProject(proj); err != nil {
		t.Fatal(err)
	}
	retr := retrieval.New(st)
	svc := New(st, retr, nil)
	prov := stubLLM{text: `{"conclusion":"符合","analysis":"已建立","evidence":[{"ref":"E1","quote":"公司已建立制度一和制度二"}],"record":"无模板"}`}
	res, err := svc.GenerateBatch(context.Background(), prov, model.ProviderConfig{Model: "stub", Name: "stub"}, BatchRequest{
		ProjectID: "proj-b", StandardID: "std-b",
	}, nil)
	if err != nil {
		t.Fatalf("GenerateBatch: %v", err)
	}
	if res.Total != 2 || res.Succeeded != 2 || res.Failed != 0 {
		t.Fatalf("batch result: %#v", res)
	}
	res2, err := svc.GenerateBatch(context.Background(), prov, model.ProviderConfig{Model: "stub", Name: "stub"}, BatchRequest{
		ProjectID: "proj-b", StandardID: "std-b", OnlyMissing: true,
	}, nil)
	if err != nil {
		t.Fatalf("GenerateBatch only missing: %v", err)
	}
	if res2.Total != 0 {
		t.Fatalf("only missing total = %d, want 0", res2.Total)
	}
	recs, _ := st.ListRecords()
	if len(recs) != 2 {
		t.Fatalf("records = %d, want 2", len(recs))
	}
	for _, r := range recs {
		if r.ProjectID != "proj-b" || r.ProjectName != "批量项目" {
			t.Fatalf("record project wrong: %#v", r)
		}
	}
}
