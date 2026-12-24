package docparse

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ledongthuc/pdf"
	"github.com/xuri/excelize/v2"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

var SupportedExt = map[string]bool{
	".pdf": true, ".docx": true, ".xlsx": true, ".pptx": true,
	".txt": true, ".md": true, ".markdown": true, ".csv": true,
	".json": true, ".yaml": true, ".yml": true, ".log": true,
	".html": true, ".htm": true, ".xml": true,
}

func IsSupported(filename string) bool {
	return SupportedExt[strings.ToLower(filepath.Ext(filename))]
}

func ParseFile(path, filename string) (string, error) {
	ext := strings.ToLower(filepath.Ext(filename))
	var text string
	var err error
	switch ext {
	case ".pdf":
		text, err = parsePDF(path)
	case ".docx":
		text, err = parseDOCX(path)
	case ".xlsx":
		text, err = parseXLSX(path)
	case ".pptx":
		text, err = parsePPTX(path)
	case ".csv":
		text, err = parseCSVFile(path)
	case ".html", ".htm":
		text, err = parseHTMLFile(path)
	default:
		text, err = parseTextFile(path)
	}
	if err != nil {
		return "", err
	}
	text = normalizeText(text)
	if strings.TrimSpace(text) == "" {
		return "", fmt.Errorf("未从文件中提取到文本（扫描件或图片型 PDF 需要先 OCR）")
	}
	return text, nil
}

func ParseBytes(data []byte, filename string) (string, error) {
	tmp, err := os.CreateTemp("", "dsa-parse-*"+filepath.Ext(filename))
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", err
	}
	tmp.Close()
	return ParseFile(name, filename)
}

func normalizeText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.ReplaceAll(s, "\u00a0", " ")
	s = strings.ReplaceAll(s, "\u200b", "")
	lines := strings.Split(s, "\n")
	var out []string
	blank := 0
	for _, line := range lines {
		line = strings.TrimRight(line, " \t")
		if strings.TrimSpace(line) == "" {
			blank++
			if blank > 2 {
				continue
			}
			out = append(out, "")
		} else {
			blank = 0
			out = append(out, line)
		}
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

// ---------- text / csv / html ----------

func decodeText(data []byte) string {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if utf8.Valid(data) {
		return string(data)
	}
	reader := transform.NewReader(bytes.NewReader(data), simplifiedchinese.GB18030.NewDecoder())
	if b, err := io.ReadAll(reader); err == nil && utf8.Valid(b) {
		return string(b)
	}
	return strings.ToValidUTF8(string(data), "")
}

func parseTextFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return decodeText(b), nil
}

func parseCSVFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	text := decodeText(b)
	r := csv.NewReader(strings.NewReader(text))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	rows, err := r.ReadAll()
	if err != nil {
		return text, nil
	}
	var sb strings.Builder
	for _, row := range rows {
		for i := range row {
			row[i] = strings.TrimSpace(row[i])
		}
		sb.WriteString(strings.Join(row, "\t"))
		sb.WriteByte('\n')
	}
	return sb.String(), nil
}

var (
	tagRe    = regexp.MustCompile(`(?s)<[^>]*>`)
	scriptRe = regexp.MustCompile(`(?is)<(script|style)[^>]*>.*?</(script|style)>`)
	brRe     = regexp.MustCompile(`(?i)<br\s*/?>`)
	blockRe  = regexp.MustCompile(`(?i)</(p|div|tr|li|h[1-6]|table|section)>`)
	spaceRe  = regexp.MustCompile(`[ \t]+`)
)

func parseHTMLFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := decodeText(b)
	s = scriptRe.ReplaceAllString(s, " ")
	s = brRe.ReplaceAllString(s, "\n")
	s = blockRe.ReplaceAllString(s, "\n")
	s = tagRe.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	s = spaceRe.ReplaceAllString(s, " ")
	return s, nil
}

// ---------- PDF ----------

func parsePDF(path string) (text string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("PDF 解析失败: %v", r)
		}
	}()
	if bin, lookErr := exec.LookPath("pdftotext"); lookErr == nil {
		cmd := exec.Command(bin, "-layout", "-enc", "UTF-8", path, "-")
		var out, stderr bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		if runErr := cmd.Run(); runErr == nil {
			if t := strings.TrimSpace(out.String()); t != "" {
				return t, nil
			}
		}
	}
	f, r, openErr := pdf.Open(path)
	if openErr != nil {
		return "", fmt.Errorf("打开 PDF 失败: %w", openErr)
	}
	defer f.Close()
	reader, getErr := r.GetPlainText()
	if getErr != nil {
		return "", fmt.Errorf("提取 PDF 文本失败: %w", getErr)
	}
	b, readErr := io.ReadAll(reader)
	if readErr != nil {
		return "", fmt.Errorf("读取 PDF 文本失败: %w", readErr)
	}
	return decodeText(b), nil
}

// ---------- DOCX ----------

func parseDOCX(path string) (string, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return "", fmt.Errorf("打开 DOCX 失败: %w", err)
	}
	defer zr.Close()
	var doc *zip.File
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			doc = f
			break
		}
	}
	if doc == nil {
		return "", fmt.Errorf("DOCX 中未找到 word/document.xml")
	}
	rc, err := doc.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	return extractWordXML(rc)
}

func extractWordXML(r io.Reader) (string, error) {
	dec := xml.NewDecoder(r)
	var sb strings.Builder
	inText := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "t":
				inText = true
			case "tab":
				sb.WriteByte('\t')
			case "br", "cr":
				sb.WriteByte('\n')
			case "tc":
				if sb.Len() > 0 && !strings.HasSuffix(sb.String(), "\n") && !strings.HasSuffix(sb.String(), "\t") {
					sb.WriteByte('\t')
				}
			case "tr":
				if sb.Len() > 0 && !strings.HasSuffix(sb.String(), "\n") {
					sb.WriteByte('\n')
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				inText = false
			case "p":
				if sb.Len() > 0 && !strings.HasSuffix(sb.String(), "\n") {
					sb.WriteByte('\n')
				}
			}
		case xml.CharData:
			if inText {
				sb.Write([]byte(t))
			}
		}
	}
	return sb.String(), nil
}

// ---------- XLSX ----------

func parseXLSX(path string) (string, error) {
	f, err := excelize.OpenFile(path, excelize.Options{RawCellValue: true})
	if err != nil {
		return "", fmt.Errorf("打开 XLSX 失败: %w", err)
	}
	defer f.Close()
	sheets := f.GetSheetList()
	var sb strings.Builder
	for _, sheet := range sheets {
		rows, err := f.GetRows(sheet)
		if err != nil {
			return "", fmt.Errorf("读取工作表 %s 失败: %w", sheet, err)
		}
		if len(sheets) > 1 {
			sb.WriteString("## 工作表: " + sheet + "\n")
		}
		for _, row := range rows {
			if len(row) == 0 {
				continue
			}
			nonEmpty := false
			for i := range row {
				row[i] = strings.TrimSpace(strings.ReplaceAll(row[i], "\n", " "))
				if row[i] != "" {
					nonEmpty = true
				}
			}
			if !nonEmpty {
				continue
			}
			sb.WriteString(strings.Join(row, "\t"))
			sb.WriteByte('\n')
		}
		sb.WriteByte('\n')
	}
	return sb.String(), nil
}

// ---------- PPTX ----------

var slideNumRe = regexp.MustCompile(`slide(\d+)\.xml$`)

func parsePPTX(path string) (string, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return "", fmt.Errorf("打开 PPTX 失败: %w", err)
	}
	defer zr.Close()
	var slides []*zip.File
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "ppt/slides/slide") && strings.HasSuffix(f.Name, ".xml") {
			slides = append(slides, f)
		}
	}
	sort.Slice(slides, func(i, j int) bool {
		a := slideNumRe.FindStringSubmatch(slides[i].Name)
		b := slideNumRe.FindStringSubmatch(slides[j].Name)
		if len(a) > 1 && len(b) > 1 {
			ai, _ := strconv.Atoi(a[1])
			bi, _ := strconv.Atoi(b[1])
			return ai < bi
		}
		return slides[i].Name < slides[j].Name
	})
	var sb strings.Builder
	for i, f := range slides {
		rc, err := f.Open()
		if err != nil {
			continue
		}
		text, _ := extractPPTXML(rc)
		rc.Close()
		if strings.TrimSpace(text) == "" {
			continue
		}
		fmt.Fprintf(&sb, "## 幻灯片 %d\n%s\n\n", i+1, text)
	}
	return sb.String(), nil
}

func extractPPTXML(r io.Reader) (string, error) {
	dec := xml.NewDecoder(r)
	var sb strings.Builder
	inText := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "t" {
				inText = true
			}
		case xml.EndElement:
			if t.Name.Local == "t" {
				inText = false
				sb.WriteByte('\n')
			}
		case xml.CharData:
			if inText {
				sb.Write([]byte(t))
			}
		}
	}
	return sb.String(), nil
}
