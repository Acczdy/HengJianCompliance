package docparse

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGeneratedTestDocuments(t *testing.T) {
	root := filepath.Join("..", "..", "testdata")
	types := []string{"制度文档", "技术材料"}
	count := 0
	for _, typ := range types {
		dir := filepath.Join(root, typ)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				t.Skip("testdata not generated")
			}
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !IsSupported(name) {
				continue
			}
			path := filepath.Join(dir, name)
			text, err := ParseFile(path, name)
			if err != nil {
				t.Errorf("%s: parse failed: %v", name, err)
				continue
			}
			if len([]rune(strings.TrimSpace(text))) < 80 {
				t.Errorf("%s: extracted text too short (%d runes)", name, len([]rune(text)))
			}
			count++
		}
	}
	if count != 22 {
		t.Errorf("parsed %d documents, want 22", count)
	}
}
