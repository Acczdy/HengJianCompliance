package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

func TestRenderDOCXStructure(t *testing.T) {
	md := `# 测试报告

## 一、执行摘要

这是 **加粗** 文本，包含 ` + "`inline code`" + ` 和 [链接](https://example.com)。

| 条款 | 指标 | 结论 |
|---|---|---|
| 5.1 | 数据分类分级 | 符合 |
| 5.2 | 访问控制 | 部分符合 |

- 问题一
- 问题二

1. 建议一
2. 建议二

> 引用说明
`
	data, err := RenderDOCX("测试报告", md)
	if err != nil {
		t.Fatalf("RenderDOCX: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	files := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		files[f.Name] = string(b)
	}
	for _, name := range []string{"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml", "word/footer1.xml", "word/_rels/document.xml.rels", "docProps/core.xml"} {
		if strings.TrimSpace(files[name]) == "" {
			t.Errorf("missing docx part %s", name)
		}
	}
	doc := files["word/document.xml"]
	for _, want := range []string{"测试报告", "执行摘要", "数据分类分级", "部分符合", "问题一", "建议一", "引用说明", "<w:tbl>", "<w:b/>", "inline code"} {
		if !strings.Contains(doc, want) {
			t.Errorf("document.xml missing %q", want)
		}
	}
	// Ensure XML is well-formed.
	dec := xml.NewDecoder(strings.NewReader(doc))
	for {
		if _, err := dec.Token(); err != nil {
			if err == io.EOF {
				break
			}
			t.Fatalf("document.xml not valid XML: %v", err)
		}
	}
}

func TestRenderDOCXAddsMissingTitle(t *testing.T) {
	data, err := RenderDOCX("自动标题", "## 一、概述\n\n正文")
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Name != "word/document.xml" {
			continue
		}
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		if !strings.Contains(string(b), "自动标题") {
			t.Fatalf("missing auto title")
		}
		return
	}
	t.Fatal("word/document.xml missing")
}

func TestRenderDOCXEmpty(t *testing.T) {
	if _, err := RenderDOCX("x", "   "); err == nil {
		t.Fatal("expected error for empty markdown")
	}
}
