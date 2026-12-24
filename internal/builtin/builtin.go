// Package builtin provides the curated, embedded standard library that is
// seeded into the store on startup.
package builtin

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

//go:embed standards/*.json
var standardsFS embed.FS

const embeddedDir = "standards"

// indicatorDef mirrors one indicator entry in an embedded standard pack.
type indicatorDef struct {
	Clause           string `json:"clause"`
	Title            string `json:"title"`
	Requirement      string `json:"requirement"`
	TestMethod       string `json:"test_method"`
	EvidenceRequired string `json:"evidence_required"`
	Category         string `json:"category"`
	Level            string `json:"level"`
	Notes            string `json:"notes"`
}

// standardDef mirrors one embedded standard pack JSON file.
type standardDef struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Source      string         `json:"source"`
	Category    string         `json:"category"`
	Version     string         `json:"version"`
	Text        string         `json:"text"`
	Indicators  []indicatorDef `json:"indicators"`
}

// Seed loads the embedded JSON packs in filename order and upserts them into
// the store as built-in standards.
//
// Rules:
//   - Existing built-in standard with the same version: preserved as-is.
//   - Existing built-in standard with a different version: overwritten.
//   - Existing non-built-in standard using a reserved built-in ID: treated as a
//     conflict and returned as an error rather than silently clobbering user data.
func Seed(st *store.Store) error {
	if st == nil {
		return errors.New("builtin: nil store")
	}

	entries, err := standardsFS.ReadDir(embeddedDir)
	if err != nil {
		return fmt.Errorf("builtin: read embedded standards: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	defs := make([]standardDef, 0, len(names))
	seen := make(map[string]string, len(names))
	for _, name := range names {
		raw, err := standardsFS.ReadFile(filepath.Join(embeddedDir, name))
		if err != nil {
			return fmt.Errorf("builtin: read embedded pack %s: %w", name, err)
		}
		var def standardDef
		if err := json.Unmarshal(raw, &def); err != nil {
			return fmt.Errorf("builtin: decode embedded pack %s: %w", name, err)
		}
		if strings.TrimSpace(def.ID) == "" {
			return fmt.Errorf("builtin: embedded pack %s is missing id", name)
		}
		if len(def.Indicators) == 0 {
			return fmt.Errorf("builtin: embedded pack %s has no indicators", name)
		}
		if prev, ok := seen[def.ID]; ok {
			return fmt.Errorf("builtin: duplicate standard id %q in %s and %s", def.ID, prev, name)
		}
		seen[def.ID] = name
		defs = append(defs, def)
	}

	priority := map[string]int{
		"builtin-gbt45577":          1,
		"builtin-djbh-level1":       2,
		"builtin-djbh-level2":       3,
		"builtin-djbh-level3":       4,
		"builtin-gbt43697":          5,
		"builtin-gbt39786":          6,
		"builtin-pipl":              7,
		"builtin-pipl-audit":        8,
		"builtin-data-security-law": 9,
		"builtin-cybersecurity-law": 10,
		"builtin-crossborder":       11,
	}
	sort.SliceStable(defs, func(i, j int) bool {
		pi, okI := priority[defs[i].ID]
		pj, okJ := priority[defs[j].ID]
		if !okI {
			pi = 100
		}
		if !okJ {
			pj = 100
		}
		return pi < pj
	})

	for _, def := range defs {
		existing, err := st.GetStandard(def.ID)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("builtin: load existing standard %q: %w", def.ID, err)
		}
		if err == nil {
			if !existing.Builtin {
				return fmt.Errorf("builtin: standard id %q is reserved for the built-in library but already exists as a user standard", def.ID)
			}
			if existing.Version == def.Version {
				if typ := defaultStandardType(def.ID); existing.StandardType != typ {
					existing.StandardType = typ
					if saveErr := st.SaveStandard(existing); saveErr != nil {
						return fmt.Errorf("builtin: update standard type %q: %w", def.ID, saveErr)
					}
				}
				continue
			}
		}

		std := buildStandard(def)
		if err == nil && !existing.CreatedAt.IsZero() {
			std.CreatedAt = existing.CreatedAt
		}
		if saveErr := st.SaveStandard(&std); saveErr != nil {
			return fmt.Errorf("builtin: save standard %q: %w", def.ID, saveErr)
		}
	}
	return nil
}

func defaultStandardType(id string) string {
	switch id {
	case "builtin-gbt45577", "builtin-djbh-level1", "builtin-djbh-level2", "builtin-djbh-level3", "builtin-gbt43697", "builtin-gbt39786":
		return "国家标准"
	case "builtin-pipl", "builtin-pipl-audit", "builtin-data-security-law", "builtin-cybersecurity-law", "builtin-crossborder":
		return "法律法规"
	default:
		return "国家标准"
	}
}

func buildStandard(def standardDef) model.Standard {
	source := def.Source
	if strings.TrimSpace(source) == "" {
		source = "builtin"
	}
	std := model.Standard{
		StandardMeta: model.StandardMeta{
			ID:           def.ID,
			Name:         def.Name,
			Filename:     source,
			Builtin:      true,
			StandardType: defaultStandardType(def.ID),
			Description:  def.Description,
			Source:       def.Source,
			Version:      def.Version,
			Size:         int64(len(def.Text)),
			Chars:        len([]rune(def.Text)),
		},
		Text:       def.Text,
		Indicators: make([]model.Indicator, 0, len(def.Indicators)),
	}
	for i, d := range def.Indicators {
		std.Indicators = append(std.Indicators, model.Indicator{
			ID:               fmt.Sprintf("%s-%03d", def.ID, i+1),
			StandardID:       def.ID,
			Clause:           d.Clause,
			Title:            d.Title,
			Requirement:      d.Requirement,
			TestMethod:       d.TestMethod,
			EvidenceRequired: d.EvidenceRequired,
			Category:         d.Category,
			Level:            d.Level,
			Notes:            d.Notes,
			Source:           "builtin",
			Order:            i + 1,
		})
	}
	return std
}
