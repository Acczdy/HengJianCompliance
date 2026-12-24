package report

import (
	"bytes"
	"errors"
	"html"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
)

const reportHTMLStyle = `
@page { size: A4; margin: 18mm 16mm; }
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 0;
  background: #f5f6f8;
  color: #1f2328;
  font-family: "Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC", "Hiragino Sans GB", "SimSun", sans-serif;
  font-size: 14px;
  line-height: 1.75;
}
main.report {
  max-width: 880px;
  margin: 24px auto;
  padding: 40px 48px;
  background: #ffffff;
  box-shadow: 0 2px 16px rgba(0, 0, 0, 0.08);
}
h1 { font-size: 26px; line-height: 1.4; margin: 0 0 18px; color: #14375e; }
h2 { font-size: 20px; line-height: 1.4; margin: 32px 0 12px; padding-bottom: 6px; border-bottom: 2px solid #1f4e79; color: #1f4e79; }
h3 { font-size: 16px; line-height: 1.4; margin: 22px 0 8px; color: #1f4e79; }
h4 { font-size: 15px; margin: 16px 0 6px; }
p { margin: 8px 0; }
ul, ol { margin: 8px 0; padding-left: 24px; }
li { margin: 4px 0; }
table { border-collapse: collapse; width: 100%; margin: 12px 0 20px; font-size: 13px; }
th, td { border: 1px solid #c9d1d9; padding: 7px 10px; text-align: left; vertical-align: top; word-break: break-word; }
th { background: #eef3f8; font-weight: 600; }
tr:nth-child(even) td { background: #fafbfc; }
blockquote { margin: 12px 0; padding: 8px 14px; border-left: 4px solid #1f4e79; background: #f3f7fb; color: #3d4450; }
code { background: #f0f2f5; padding: 1px 5px; border-radius: 3px; font-family: Consolas, "Menlo", monospace; font-size: 12px; }
pre { background: #f6f8fa; padding: 12px; border-radius: 6px; overflow: auto; }
pre code { background: transparent; padding: 0; }
hr { border: none; border-top: 1px solid #d8dee4; margin: 24px 0; }
strong { font-weight: 600; }
@media print {
  body { background: #ffffff; font-size: 11pt; }
  main.report { max-width: none; margin: 0; padding: 0; box-shadow: none; }
  h2, h3 { page-break-after: avoid; break-after: avoid; }
  table, tr, td, th { page-break-inside: avoid; break-inside: avoid; }
  thead { display: table-header-group; }
}
`

var reportMarkdown = goldmark.New(goldmark.WithExtensions(extension.GFM))

// RenderHTML converts a Markdown report into a standalone, print-friendly
// Chinese HTML document.
func RenderHTML(title, markdown string) ([]byte, error) {
	if strings.TrimSpace(markdown) == "" {
		return nil, errors.New("报告内容为空，无法导出 HTML")
	}
	var body bytes.Buffer
	if err := reportMarkdown.Convert([]byte(markdown), &body); err != nil {
		return nil, err
	}
	if strings.TrimSpace(title) == "" {
		title = "测评报告"
	}
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n")
	b.WriteString("<meta charset=\"utf-8\">\n")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	b.WriteString("<title>")
	b.WriteString(html.EscapeString(title))
	b.WriteString("</title>\n<style>")
	b.WriteString(reportHTMLStyle)
	b.WriteString("</style>\n</head>\n<body>\n<main class=\"report\">\n")
	b.WriteString(body.String())
	b.WriteString("</main>\n</body>\n</html>\n")
	return []byte(b.String()), nil
}
