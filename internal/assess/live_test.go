package assess

import (
	"context"
	"iter"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/retrieval"
	"data-security-assessor/internal/store"
)

type blockingLLM struct {
	started chan struct{}
	release chan struct{}
	text    string
}

func (b blockingLLM) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	select {
	case b.started <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
	case <-ctx.Done():
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(b.text)}}, "end_turn", llm.Usage{}, nil
}

func (b blockingLLM) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestGenerateBatchPublishesLiveIndicatorState(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	std := &model.Standard{
		StandardMeta: model.StandardMeta{ID: "std-live", Name: "实时标准"},
		Text:         "实时标准",
		Indicators: []model.Indicator{
			{ID: "ind-1", StandardID: "std-live", Clause: "1.1", Title: "指标一", Requirement: "要求一"},
			{ID: "ind-2", StandardID: "std-live", Clause: "1.2", Title: "指标二", Requirement: "要求二"},
		},
	}
	if err := st.SaveStandard(std); err != nil {
		t.Fatal(err)
	}
	docText := "已建立指标一和指标二，满足要求一和要求二。"
	doc := &model.EvidenceDoc{
		EvidenceMeta: model.EvidenceMeta{ID: "doc-live", Name: "制度", Filename: "a.md", Type: "md"},
		Text:         docText,
		Chunks:       retrieval.ChunkText(docText, 200, 20),
	}
	if err := st.SaveEvidence(doc); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveProject(&model.Project{ID: "proj-live", Name: "实时项目", StandardID: "std-live", DocIDs: []string{"doc-live"}}); err != nil {
		t.Fatal(err)
	}
	svc := New(st, retrieval.New(st), nil)
	prov := blockingLLM{
		started: make(chan struct{}, 2),
		release: make(chan struct{}),
		text:    `{"conclusion":"符合","analysis":"已建立","evidence":[{"ref":"E1","quote":"已建立指标一和指标二"}],"record":"无模板"}`,
	}
	done := make(chan error, 1)
	go func() {
		_, err := svc.GenerateBatch(context.Background(), prov, model.ProviderConfig{Model: "stub", Name: "stub"}, BatchRequest{
			ProjectID: "proj-live", StandardID: "std-live",
		}, nil)
		done <- err
	}()

	deadline := time.After(3 * time.Second)
	for i := 0; i < 2; i++ {
		select {
		case <-prov.started:
		case <-deadline:
			t.Fatal("batch workers did not start")
		}
	}
	live := svc.LiveIndicatorBatch("proj-live", "std-live")
	if !live.Running || live.Total != 2 || live.Done != 0 || len(live.RunningIDs) != 2 {
		t.Fatalf("live status wrong: %+v", live)
	}

	graph := &model.GraphResponse{
		Mode:       "indicator",
		StandardID: "std-live",
		Nodes: []model.GraphNode{
			{ID: "project:proj-live", Type: "project", Label: "实时项目", Status: "idle"},
			{ID: "category:类别", Type: "category", Label: "类别", Status: "未评估"},
			{ID: "indicator:ind-1", Type: "indicator", Label: "指标一", Status: "符合", Group: "类别"},
			{ID: "indicator:ind-2", Type: "indicator", Label: "指标二", Status: "符合", Group: "类别"},
		},
	}
	ApplyIndicatorLive(graph, live)
	if !graph.Running || graph.ActiveNodeID == "" || !graph.Progress.Running || graph.Progress.TotalChecks != 2 {
		t.Fatalf("live graph header wrong: %+v", graph)
	}
	for _, n := range graph.Nodes {
		if n.Type == "indicator" && n.Status != "running" {
			t.Fatalf("running indicator should override old result: %+v", n)
		}
	}
	if graph.Nodes[1].Status != "评估中" || graph.Nodes[0].Status != "running" {
		t.Fatalf("category/project live status wrong: %+v", graph.Nodes)
	}

	close(prov.release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("batch failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("batch did not finish after release")
	}
	after := svc.LiveIndicatorBatch("proj-live", "std-live")
	if after.Running || after.BatchID == "" {
		t.Fatalf("live state should finish with batch id preserved: %+v", after)
	}
	graphFinal := &model.GraphResponse{
		Mode: "indicator",
		Nodes: []model.GraphNode{{ID: "indicator:ind-1", Type: "indicator", Status: "符合"}},
	}
	ApplyIndicatorLive(graphFinal, after)
	if graphFinal.Running || graphFinal.Nodes[0].Status != "符合" {
		t.Fatalf("finished batch should not override final graph: %+v", graphFinal)
	}
}
