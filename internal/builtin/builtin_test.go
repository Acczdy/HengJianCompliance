package builtin

import (
	"testing"

	"data-security-assessor/internal/store"
)

func TestSeedBuiltinStandards(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := Seed(st); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	list, err := st.ListStandards()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 11 {
		t.Fatalf("seeded %d standards, want 11", len(list))
	}
	wantOrder := []string{
		"builtin-gbt45577", "builtin-djbh-level1", "builtin-djbh-level2", "builtin-djbh-level3",
		"builtin-gbt43697", "builtin-gbt39786",
		"builtin-pipl", "builtin-pipl-audit", "builtin-data-security-law", "builtin-cybersecurity-law",
		"builtin-crossborder",
	}
	minCounts := map[string]int{
		"builtin-gbt45577":          24,
		"builtin-djbh-level1":       30,
		"builtin-djbh-level2":       30,
		"builtin-djbh-level3":       30,
		"builtin-gbt43697":          12,
		"builtin-gbt39786":          12,
		"builtin-pipl":              12,
		"builtin-pipl-audit":        12,
		"builtin-data-security-law": 14,
		"builtin-cybersecurity-law": 14,
		"builtin-crossborder":       10,
	}
	for i, id := range wantOrder {
		if list[i].ID != id {
			t.Errorf("index %d: got %s want %s", i, list[i].ID, id)
		}
		if !list[i].Builtin {
			t.Errorf("%s not marked builtin", id)
		}
		if list[i].IndicatorCount < minCounts[id] {
			t.Errorf("%s has %d indicators, want >= %d", id, list[i].IndicatorCount, minCounts[id])
		}
		std, err := st.GetStandard(id)
		if err != nil {
			t.Fatalf("get %s: %v", id, err)
		}
		seen := map[string]bool{}
		for _, ind := range std.Indicators {
			if ind.ID == "" || seen[ind.ID] {
				t.Errorf("%s: invalid/duplicate indicator id %q", id, ind.ID)
			}
			seen[ind.ID] = true
			if ind.Requirement == "" || ind.Title == "" {
				t.Errorf("%s: indicator %s missing title/requirement", id, ind.ID)
			}
			if ind.Source != "builtin" {
				t.Errorf("%s: indicator %s source = %q", id, ind.ID, ind.Source)
			}
		}
	}
	// Seed must be idempotent.
	if err := Seed(st); err != nil {
		t.Fatalf("second Seed: %v", err)
	}
	list2, _ := st.ListStandards()
	if len(list2) != 11 {
		t.Fatalf("after second seed got %d standards", len(list2))
	}
	std2, _ := st.GetStandard("builtin-gbt45577")
	if len(std2.Indicators) != list[0].IndicatorCount && list[0].ID == "builtin-gbt45577" {
		t.Fatalf("idempotent seed changed indicator count")
	}
}
