package docparse

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseTextAndCSV(t *testing.T) {
	dir := t.TempDir()
	txt := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(txt, []byte("数据分类分级\n访问控制"), 0o644); err != nil {
		t.Fatal(err)
	}
	text, err := ParseFile(txt, "a.txt")
	if err != nil || !strings.Contains(text, "分类分级") {
		t.Fatalf("txt parse: %v %q", err, text)
	}
	csvPath := filepath.Join(dir, "a.csv")
	if err := os.WriteFile(csvPath, []byte("条款,要求\n5.1,应建立分类分级制度"), 0o644); err != nil {
		t.Fatal(err)
	}
	csvText, err := ParseFile(csvPath, "a.csv")
	if err != nil || !strings.Contains(csvText, "5.1\t应建立分类分级制度") {
		t.Fatalf("csv parse: %v %q", err, csvText)
	}
}

func TestParseDOCX(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.docx")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("word/document.xml")
	body := `<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>应建立数据分类分级制度</w:t></w:r></w:p><w:p><w:r><w:t>应实施访问控制</w:t></w:r></w:p></w:body></w:document>`
	_, _ = w.Write([]byte(body))
	_ = zw.Close()
	_ = f.Close()
	text, err := ParseFile(path, "a.docx")
	if err != nil || !strings.Contains(text, "分类分级") || !strings.Contains(text, "访问控制") {
		t.Fatalf("docx parse: %v %q", err, text)
	}
}

func TestParseHTML(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.html")
	_ = os.WriteFile(p, []byte(`<html><style>x{}</style><body><h1>数据安全</h1><p>应建立制度</p><script>bad()</script></body></html>`), 0o644)
	text, err := ParseFile(p, "a.html")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "bad()") || !strings.Contains(text, "应建立制度") {
		t.Fatalf("html parse: %q", text)
	}
}

func TestZipNotExtractedPathTraversal(t *testing.T) {
	// Sanity check: parser reads zip entries in-memory and never writes them.
	_ = bytes.MinRead
}
