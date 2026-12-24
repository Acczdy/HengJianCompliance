package retrieval

import (
	"strings"
	"testing"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

func TestTokenizeChineseBigrams(t *testing.T) {
	toks := Tokenize("数据分类分级 data-security 2026")
	joined := strings.Join(toks, "|")
	for _, want := range []string{"数据", "据分", "分类", "分级", "data", "security", "2026"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("token %q missing from %q", want, joined)
		}
	}
}

func TestChunkTextOverlapAndBoundaries(t *testing.T) {
	text := strings.Repeat("这是第一段内容。", 80) + "\n" + strings.Repeat("这是第二段内容。", 80)
	chunks := ChunkText(text, 300, 40)
	if len(chunks) < 3 {
		t.Fatalf("expected multiple chunks, got %d", len(chunks))
	}
	for i, c := range chunks {
		if c.Index != i {
			t.Fatalf("chunk index = %d want %d", c.Index, i)
		}
		if strings.TrimSpace(c.Text) == "" {
			t.Fatalf("chunk %d is empty", i)
		}
	}
	if chunks[2].Start == 0 {
		t.Fatalf("expected non-zero byte offset")
	}
}

func TestSearchBM25Chinese(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	doc1 := &model.EvidenceDoc{
		EvidenceMeta: model.EvidenceMeta{ID: "doc-1", Name: "分类分级制度", Filename: "a.md", Type: "md"},
		Text:         "公司已建立数据分类分级管理制度，明确核心数据、重要数据和一般数据的识别与审批流程。",
		Chunks:       ChunkText("公司已建立数据分类分级管理制度，明确核心数据、重要数据和一般数据的识别与审批流程。", 200, 20),
	}
	doc2 := &model.EvidenceDoc{
		EvidenceMeta: model.EvidenceMeta{ID: "doc-2", Name: "应急预案", Filename: "b.md", Type: "md"},
		Text:         "制定数据安全事件应急预案，每年组织一次应急演练。",
		Chunks:       ChunkText("制定数据安全事件应急预案，每年组织一次应急演练。", 200, 20),
	}
	if err := st.SaveEvidence(doc1); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEvidence(doc2); err != nil {
		t.Fatal(err)
	}
	svc := New(st)
	hits := svc.Search("数据分类分级 审批", nil, 5)
	if len(hits) == 0 {
		t.Fatal("expected hits")
	}
	if hits[0].DocID != "doc-1" {
		t.Fatalf("top hit = %s, want doc-1", hits[0].DocID)
	}
	hits2 := svc.Search("应急演练", []string{"doc-1"}, 5)
	if len(hits2) != 0 {
		t.Fatalf("doc_ids filter failed, got %d hits", len(hits2))
	}
}
