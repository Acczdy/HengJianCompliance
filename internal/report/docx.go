package report

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	docxNSW = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
	docxNSR = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
)

func xmlEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&apos;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func xmlText(s string) string {
	// Preserve line breaks inside a run as <w:br/>.
	parts := strings.Split(s, "\n")
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			b.WriteString("</w:t><w:br/><w:t xml:space=\"preserve\">")
		}
		b.WriteString(xmlEscape(p))
	}
	return b.String()
}

type runOpts struct {
	bold   bool
	code   bool
	italic bool
	color  string
	size   int // half-points; 0 = inherit
}

func runXML(text string, o runOpts) string {
	if text == "" {
		return ""
	}
	var rPr strings.Builder
	rPr.WriteString("<w:rPr>")
	if o.code {
		rPr.WriteString(`<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="宋体"/>`)
	}
	if o.bold {
		rPr.WriteString("<w:b/><w:bCs/>")
	}
	if o.italic {
		rPr.WriteString("<w:i/><w:iCs/>")
	}
	if o.color != "" {
		rPr.WriteString(`<w:color w:val="` + o.color + `"/>`)
	}
	if o.size > 0 {
		rPr.WriteString(fmt.Sprintf(`<w:sz w:val="%d"/><w:szCs w:val="%d"/>`, o.size, o.size))
	}
	if o.code {
		rPr.WriteString(`<w:shd w:val="clear" w:color="auto" w:fill="F1F5F9"/>`)
	}
	rPr.WriteString("</w:rPr>")
	return `<w:r>` + rPr.String() + `<w:t xml:space="preserve">` + xmlText(text) + `</w:t></w:r>`
}

var (
	headingRe    = regexp.MustCompile(`^(#{1,6})\s+(.*)$`)
	bulletRe     = regexp.MustCompile(`^[-*+]\s+(.*)$`)
	orderedRe    = regexp.MustCompile(`^(\d+[.)])\s+(.*)$`)
	tableSepRe   = regexp.MustCompile(`^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$`)
	codeFenceRe  = regexp.MustCompile("^```")
	linkInlineRe = regexp.MustCompile(`\[([^\]]+)\]\(([^)]+)\)`)
)

func inlineRuns(text string, base runOpts) string {
	// Convert [text](url) to "text (url)" first; avoids URL markup in Word.
	text = linkInlineRe.ReplaceAllString(text, "$1（$2）")
	var b strings.Builder
	for len(text) > 0 {
		if strings.HasPrefix(text, "**") {
			if end := strings.Index(text[2:], "**"); end >= 0 {
				o := base
				o.bold = true
				b.WriteString(runXML(text[2:2+end], o))
				text = text[2+end+2:]
				continue
			}
		}
		if strings.HasPrefix(text, "`") {
			if end := strings.Index(text[1:], "`"); end >= 0 {
				o := base
				o.code = true
				b.WriteString(runXML(text[1:1+end], o))
				text = text[1+end+1:]
				continue
			}
		}
		if strings.HasPrefix(text, "*") && !strings.HasPrefix(text, "**") {
			if end := strings.Index(text[1:], "*"); end > 0 {
				o := base
				o.italic = true
				b.WriteString(runXML(text[1:1+end], o))
				text = text[1+end+1:]
				continue
			}
		}
		// Plain text until the next potential marker.
		next := len(text)
		for _, marker := range []string{"**", "`", "*"} {
			if i := strings.Index(text[1:], marker); i >= 0 && i+1 < next {
				next = i + 1
			}
		}
		if next <= 0 {
			next = 1
		}
		b.WriteString(runXML(text[:next], base))
		text = text[next:]
	}
	return b.String()
}

func paragraphXML(runs, pPr string) string {
	var b strings.Builder
	b.WriteString("<w:p>")
	if pPr != "" {
		b.WriteString("<w:pPr>")
		b.WriteString(pPr)
		b.WriteString("</w:pPr>")
	}
	b.WriteString(runs)
	b.WriteString("</w:p>")
	return b.String()
}

func headingXML(level int, text string) string {
	sizes := map[int]int{1: 36, 2: 28, 3: 24, 4: 22, 5: 21, 6: 21}
	size := sizes[level]
	if size == 0 {
		size = 21
	}
	spaceBefore := map[int]int{1: 0, 2: 320, 3: 240, 4: 160}[level]
	spaceAfter := map[int]int{1: 240, 2: 160, 3: 120, 4: 80}[level]
	pPr := fmt.Sprintf(`<w:spacing w:before="%d" w:after="%d"/><w:keepNext/>`, spaceBefore, spaceAfter)
	if level == 2 {
		pPr += `<w:pBdr><w:bottom w:val="single" w:sz="6" w:space="4" w:color="1F4E79"/></w:pBdr>`
	}
	o := runOpts{bold: true, color: "1F4E79", size: size}
	if level == 1 {
		o.color = "14375E"
		pPr = fmt.Sprintf(`<w:jc w:val="center"/><w:spacing w:before="0" w:after="%d"/>`, spaceAfter)
	}
	return paragraphXML(inlineRuns(text, o), pPr)
}

func splitTableRow(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "|")
	line = strings.TrimSuffix(line, "|")
	var cells []string
	var cur strings.Builder
	escaped := false
	for _, r := range line {
		if escaped {
			if r == '|' {
				cur.WriteRune('|')
			} else {
				cur.WriteRune('\\')
				cur.WriteRune(r)
			}
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if r == '|' {
			cells = append(cells, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	if escaped {
		cur.WriteRune('\\')
	}
	cells = append(cells, strings.TrimSpace(cur.String()))
	return cells
}

func tableXML(rows [][]string) string {
	if len(rows) == 0 {
		return ""
	}
	ncols := 0
	for _, r := range rows {
		if len(r) > ncols {
			ncols = len(r)
		}
	}
	if ncols == 0 {
		return ""
	}
	const totalWidth = 9000
	colW := totalWidth / ncols
	var b strings.Builder
	b.WriteString("<w:tbl><w:tblPr>")
	b.WriteString(`<w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="autofit"/>`)
	b.WriteString(`<w:tblBorders>`)
	for _, edge := range []string{"top", "left", "bottom", "right", "insideH", "insideV"} {
		b.WriteString(`<w:` + edge + ` w:val="single" w:sz="4" w:space="0" w:color="94A3B8"/>`)
	}
	b.WriteString(`</w:tblBorders>`)
	b.WriteString(`<w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:left w:w="90" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:right w:w="90" w:type="dxa"/></w:tblCellMar>`)
	b.WriteString("</w:tblPr><w:tblGrid>")
	for i := 0; i < ncols; i++ {
		b.WriteString(fmt.Sprintf(`<w:gridCol w:w="%d"/>`, colW))
	}
	b.WriteString("</w:tblGrid>")
	for ri, row := range rows {
		b.WriteString("<w:tr>")
		if ri == 0 {
			b.WriteString("<w:trPr><w:tblHeader/></w:trPr>")
		}
		for ci := 0; ci < ncols; ci++ {
			cell := ""
			if ci < len(row) {
				cell = row[ci]
			}
			b.WriteString(`<w:tc><w:tcPr>`)
			b.WriteString(fmt.Sprintf(`<w:tcW w:w="%d" w:type="dxa"/>`, colW))
			if ri == 0 {
				b.WriteString(`<w:shd w:val="clear" w:color="auto" w:fill="DCE8F5"/>`)
			}
			b.WriteString(`</w:tcPr>`)
			o := runOpts{size: 18}
			if ri == 0 {
				o.bold = true
				o.color = "1F3864"
			}
			pPr := `<w:spacing w:after="0" w:line="280" w:lineRule="auto"/>`
			b.WriteString(paragraphXML(inlineRuns(cell, o), pPr))
			b.WriteString("</w:tc>")
		}
		b.WriteString("</w:tr>")
	}
	b.WriteString("</w:tbl>")
	// Word requires a paragraph after a table; also gives spacing.
	b.WriteString(paragraphXML("", `<w:spacing w:after="80"/>`))
	return b.String()
}

func markdownToWordBody(markdown string) string {
	lines := strings.Split(strings.ReplaceAll(markdown, "\r\n", "\n"), "\n")
	var b strings.Builder
	inCode := false
	var codeLines []string

	flushCode := func() {
		if len(codeLines) == 0 {
			return
		}
		for _, line := range codeLines {
			o := runOpts{code: true, size: 18}
			pPr := `<w:ind w:left="360"/><w:spacing w:after="0" w:line="280" w:lineRule="auto"/><w:shd w:val="clear" w:color="auto" w:fill="F6F8FA"/>`
			b.WriteString(paragraphXML(runXML(line, o), pPr))
		}
		b.WriteString(paragraphXML("", `<w:spacing w:after="80"/>`))
		codeLines = nil
	}

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trim := strings.TrimSpace(line)

		if codeFenceRe.MatchString(trim) {
			if inCode {
				flushCode()
				inCode = false
			} else {
				inCode = true
				codeLines = nil
			}
			continue
		}
		if inCode {
			codeLines = append(codeLines, line)
			continue
		}
		if trim == "" {
			continue
		}

		// Table block
		if strings.HasPrefix(trim, "|") && strings.HasSuffix(trim, "|") {
			var rows [][]string
			j := i
			for ; j < len(lines); j++ {
				t := strings.TrimSpace(lines[j])
				if !strings.HasPrefix(t, "|") || !strings.HasSuffix(t, "|") {
					break
				}
				if tableSepRe.MatchString(t) {
					continue
				}
				rows = append(rows, splitTableRow(t))
			}
			if len(rows) > 0 {
				b.WriteString(tableXML(rows))
			}
			i = j - 1
			continue
		}

		if m := headingRe.FindStringSubmatch(trim); m != nil {
			level := len(m[1])
			if level > 6 {
				level = 6
			}
			b.WriteString(headingXML(level, strings.TrimSpace(m[2])))
			continue
		}

		if trim == "---" || trim == "***" || trim == "___" {
			b.WriteString(paragraphXML("", `<w:pBdr><w:bottom w:val="single" w:sz="4" w:space="1" w:color="D8DEE4"/></w:pBdr><w:spacing w:after="120"/>`))
			continue
		}

		if m := bulletRe.FindStringSubmatch(trim); m != nil {
			runs := runXML("• ", runOpts{}) + inlineRuns(strings.TrimSpace(m[1]), runOpts{})
			pPr := `<w:ind w:left="420" w:hanging="220"/><w:spacing w:after="80" w:line="340" w:lineRule="auto"/>`
			b.WriteString(paragraphXML(runs, pPr))
			continue
		}
		if m := orderedRe.FindStringSubmatch(trim); m != nil {
			runs := runXML(m[1]+" ", runOpts{bold: true}) + inlineRuns(strings.TrimSpace(m[2]), runOpts{})
			pPr := `<w:ind w:left="420" w:hanging="280"/><w:spacing w:after="80" w:line="340" w:lineRule="auto"/>`
			b.WriteString(paragraphXML(runs, pPr))
			continue
		}

		if strings.HasPrefix(trim, ">") {
			quote := strings.TrimSpace(strings.TrimPrefix(trim, ">"))
			runs := inlineRuns(quote, runOpts{italic: true, color: "475569"})
			pPr := `<w:ind w:left="420"/><w:pBdr><w:left w:val="single" w:sz="12" w:space="8" w:color="93C5FD"/></w:pBdr><w:spacing w:after="100"/>`
			b.WriteString(paragraphXML(runs, pPr))
			continue
		}

		// Regular paragraph: collect consecutive plain lines.
		para := []string{trim}
		for j := i + 1; j < len(lines); j++ {
			t := strings.TrimSpace(lines[j])
			if t == "" || codeFenceRe.MatchString(t) || headingRe.MatchString(t) || bulletRe.MatchString(t) || orderedRe.MatchString(t) || strings.HasPrefix(t, "|") || strings.HasPrefix(t, ">") || t == "---" || t == "***" {
				break
			}
			para = append(para, t)
			i = j
		}
		runs := inlineRuns(strings.Join(para, "\n"), runOpts{})
		pPr := `<w:ind w:firstLine="420"/><w:spacing w:after="120" w:line="360" w:lineRule="auto"/><w:jc w:val="both"/>`
		b.WriteString(paragraphXML(runs, pPr))
	}

	if inCode {
		flushCode()
	}
	return b.String()
}

func docxStylesXML() string {
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="` + docxNSW + `">
  <w:docDefaults>
    <w:rPrDefault>
      <w:rPr>
        <w:rFonts w:ascii="宋体" w:hAnsi="宋体" w:eastAsia="宋体" w:cs="宋体"/>
        <w:sz w:val="21"/>
        <w:szCs w:val="21"/>
        <w:lang w:val="en-US" w:eastAsia="zh-CN"/>
      </w:rPr>
    </w:rPrDefault>
    <w:pPrDefault>
      <w:pPr><w:spacing w:after="120" w:line="360" w:lineRule="auto"/></w:pPr>
    </w:pPrDefault>
  </w:docDefaults>
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal">
    <w:name w:val="Normal"/>
    <w:qFormat/>
  </w:style>
</w:styles>`
}

func docxFooterXML() string {
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="` + docxNSW + `">
  <w:p>
    <w:pPr><w:jc w:val="center"/></w:pPr>
    <w:r><w:rPr><w:sz w:val="18"/><w:color w:val="777777"/></w:rPr><w:t>第 </w:t></w:r>
    <w:r><w:rPr><w:sz w:val="18"/><w:color w:val="777777"/></w:rPr><w:fldChar w:fldCharType="begin"/><w:instrText xml:space="preserve"> PAGE </w:instrText><w:fldChar w:fldCharType="end"/></w:r>
    <w:r><w:rPr><w:sz w:val="18"/><w:color w:val="777777"/></w:rPr><w:t> 页</w:t></w:r>
  </w:p>
</w:ftr>`
}

func docxDocumentXML(body string) string {
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="` + docxNSW + `" xmlns:r="` + docxNSR + `">
  <w:body>
` + body + `
    <w:sectPr>
      <w:footerReference w:type="default" r:id="rId2"/>
      <w:pgSz w:w="11906" w:h="16838"/>
      <w:pgMar w:top="1247" w:right="1134" w:bottom="1134" w:left="1247" w:header="851" w:footer="992" w:gutter="0"/>
      <w:cols w:space="425"/>
      <w:docGrid w:type="lines" w:linePitch="312"/>
    </w:sectPr>
  </w:body>
</w:document>`
}

// RenderDOCX converts a Markdown report into a Word .docx document.
func RenderDOCX(title, markdown string) ([]byte, error) {
	markdown = strings.TrimSpace(strings.ReplaceAll(markdown, "\r\n", "\n"))
	if markdown == "" {
		return nil, errors.New("报告内容为空，无法导出 Word")
	}
	if title == "" {
		title = "测评报告"
	}
	// Make sure the document starts with a visible title heading.
	if !strings.HasPrefix(markdown, "# ") {
		markdown = "# " + title + "\n\n" + markdown
	}
	body := markdownToWordBody(markdown)
	now := time.Now().UTC().Format(time.RFC3339)

	files := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
  <Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>`,
		"_rels/.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>
</Relationships>`,
		"word/_rels/document.xml.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>
</Relationships>`,
		"word/document.xml": docxDocumentXML(body),
		"word/styles.xml":   docxStylesXML(),
		"word/footer1.xml":  docxFooterXML(),
		"docProps/core.xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <dc:title>` + xmlEscape(title) + `</dc:title>
  <dc:creator>衡鉴合规测评智能体</dc:creator>
  <cp:lastModifiedBy>衡鉴合规测评智能体</cp:lastModifiedBy>
  <dcterms:created xsi:type="dcterms:W3CDTF">` + now + `</dcterms:created>
  <dcterms:modified xsi:type="dcterms:W3CDTF">` + now + `</dcterms:modified>
</cp:coreProperties>`,
		"docProps/app.xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
  <Application>衡鉴合规测评智能体</Application>
</Properties>`,
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	order := []string{"[Content_Types].xml", "_rels/.rels", "docProps/core.xml", "docProps/app.xml", "word/document.xml", "word/styles.xml", "word/footer1.xml", "word/_rels/document.xml.rels"}
	for _, name := range order {
		w, err := zw.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(files[name])); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
