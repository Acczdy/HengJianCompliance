package assess

import (
	"context"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"

	"data-security-assessor/internal/llmprov"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/sensitive"
	"data-security-assessor/internal/store"
)

type captureProvider struct {
	req llm.CompletionRequest
}

func (c *captureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	c.req = req
	reply := `{"conclusion":"符合","analysis":"制度已建立","evidence":[{"ref":"E1","quote":"公司已建立口令策略"}],"record":"无模板"}`
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(reply)}}, "end_turn", llm.Usage{}, nil
}

func (c *captureProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestGenerateWithProviderMasksEvidenceSentToLLM(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	std := &model.Standard{
		StandardMeta: model.StandardMeta{ID: "std-sec", Name: "口令标准"},
		Text:         "口令标准",
		Indicators: []model.Indicator{{
			ID: "ind-pwd", StandardID: "std-sec", Clause: "6.1", Title: "口令策略",
			Requirement: "应配置强口令策略并定期更换口令。",
		}},
	}
	if err := st.SaveStandard(std); err != nil {
		t.Fatal(err)
	}
	docText := "口令策略要求：password=SuperSecret123，管理员手机 13800138000，身份证 110101199003071234。公司已建立口令策略，要求复杂度与定期更换。"
	doc := &model.EvidenceDoc{
		EvidenceMeta: model.EvidenceMeta{ID: "doc-sec", Name: "口令制度", Filename: "pwd.md", Type: "md"},
		Text:         docText,
		Chunks:       retrieval.ChunkText(docText, 500, 50),
	}
	if err := st.SaveEvidence(doc); err != nil {
		t.Fatal(err)
	}
	lm, err := llmprov.New(st)
	if err != nil {
		t.Fatal(err)
	}
	svc := New(st, retrieval.New(st), lm)
	pc := model.ProviderConfig{Model: "capture", Name: "capture"}

	prov := &captureProvider{}
	if _, err := svc.GenerateWithProvider(context.Background(), prov, pc, GenerateRequest{
		StandardID: std.ID, IndicatorID: "ind-pwd",
	}); err != nil {
		t.Fatalf("GenerateWithProvider: %v", err)
	}
	prompt := prov.req.Messages[0].Text()
	for _, leaked := range []string{"SuperSecret123", "13800138000", "110101199003071234"} {
		if strings.Contains(prompt, leaked) {
			t.Errorf("evidence prompt leaked %q:\n%s", leaked, prompt)
		}
	}
	if !strings.Contains(prompt, sensitive.MaskToken) {
		t.Errorf("evidence prompt missing mask token:\n%s", prompt)
	}

	// Turning the switch off keeps evidence raw.
	f := false
	cfg := lm.Config()
	cfg.SensitiveSanitize = &f
	if err := lm.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	prov2 := &captureProvider{}
	if _, err := svc.GenerateWithProvider(context.Background(), prov2, pc, GenerateRequest{
		StandardID: std.ID, IndicatorID: "ind-pwd",
	}); err != nil {
		t.Fatalf("GenerateWithProvider disabled: %v", err)
	}
	prompt2 := prov2.req.Messages[0].Text()
	if !strings.Contains(prompt2, "SuperSecret123") {
		t.Errorf("disabled switch should keep raw evidence:\n%s", prompt2)
	}
}

func TestGenerateWithProviderProjectPolicyAndAudit(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	std := &model.Standard{
		StandardMeta: model.StandardMeta{ID: "std-pol", Name: "策略标准"},
		Text:         "策略标准",
		Indicators: []model.Indicator{{
			ID: "ind-pol", StandardID: "std-pol", Clause: "7.1", Title: "口令策略",
			Requirement: "应配置强口令策略。",
		}},
	}
	if err := st.SaveStandard(std); err != nil {
		t.Fatal(err)
	}
	docText := "口令策略要求：password=SuperSecret123，管理员手机 13800138000。公司已建立口令策略。"
	doc := &model.EvidenceDoc{
		EvidenceMeta: model.EvidenceMeta{ID: "doc-pol", Name: "口令制度", Filename: "pwd.md", Type: "md"},
		Text:         docText,
		Chunks:       retrieval.ChunkText(docText, 500, 50),
	}
	if err := st.SaveEvidence(doc); err != nil {
		t.Fatal(err)
	}
	// Project overrides rules to credentials only; mobile must remain raw.
	proj := &model.Project{
		ID: "proj-pol", Name: "策略项目", StandardID: std.ID, DocIDs: []string{"doc-pol"},
		SensitiveRuleIDs: []string{sensitive.RuleCredentials},
	}
	if err := st.SaveProject(proj); err != nil {
		t.Fatal(err)
	}
	lm, err := llmprov.New(st)
	if err != nil {
		t.Fatal(err)
	}
	svc := New(st, retrieval.New(st), lm)
	prov := &captureProvider{}
	if _, err := svc.GenerateWithProvider(context.Background(), prov, model.ProviderConfig{Model: "capture", Name: "capture"}, GenerateRequest{
		ProjectID: "proj-pol", StandardID: std.ID, IndicatorID: "ind-pol",
	}); err != nil {
		t.Fatalf("GenerateWithProvider: %v", err)
	}
	prompt := prov.req.Messages[0].Text()
	if strings.Contains(prompt, "SuperSecret123") {
		t.Errorf("credentials rule should mask password:\n%s", prompt)
	}
	if !strings.Contains(prompt, "13800138000") {
		t.Errorf("mobile rule is disabled by project policy, should remain raw:\n%s", prompt)
	}
	events, err := st.ListAuditEvents()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range events {
		if ev.Type == "sanitize" && ev.Source == "evidence_prompt" && ev.ProjectID == "proj-pol" && ev.Items > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected evidence_prompt sanitize audit event, got %+v", events)
	}

	// Project switch off keeps evidence raw.
	off := false
	proj.SensitiveSanitize = &off
	if err := st.SaveProject(proj); err != nil {
		t.Fatal(err)
	}
	prov2 := &captureProvider{}
	if _, err := svc.GenerateWithProvider(context.Background(), prov2, model.ProviderConfig{Model: "capture", Name: "capture"}, GenerateRequest{
		ProjectID: "proj-pol", StandardID: std.ID, IndicatorID: "ind-pol",
	}); err != nil {
		t.Fatalf("GenerateWithProvider off: %v", err)
	}
	prompt2 := prov2.req.Messages[0].Text()
	if !strings.Contains(prompt2, "SuperSecret123") {
		t.Errorf("project off should keep raw evidence:\n%s", prompt2)
	}
}
