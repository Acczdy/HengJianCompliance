#!/usr/bin/env python3
"""Generate the data-security assessment test document package.

Source files live in scripts/testdocs/*.md with YAML-like frontmatter.
Outputs:
  testdata/制度文档/*.pdf|docx|md|txt
  testdata/技术材料/*.pdf|docx|md|txt
  testdata/manifest.csv
"""
from __future__ import annotations

import csv
import os
import re
import shutil
from pathlib import Path

import markdown
from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from weasyprint import HTML

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "scripts" / "testdocs"
OUT_ROOT = ROOT / "testdata"
COMPANY = "星河数据科技有限公司"
FONT_CJK = "Droid Sans Fallback"


def parse_source(path: Path):
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---"):
        raise ValueError(f"missing frontmatter: {path}")
    parts = text.split("---", 2)
    meta_raw, body = parts[1], parts[2].lstrip("\n")
    meta = {}
    for line in meta_raw.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        meta[k.strip()] = v.strip().strip('"').strip("'")
    for key in ("title", "type", "format", "order"):
        if key not in meta:
            raise ValueError(f"{path} missing frontmatter field {key}")
    return meta, body.strip() + "\n"


def doc_filename(meta):
    order = int(meta["order"])
    title = re.sub(r'[\\/:*?"<>|]', "_", meta["title"])
    return f"{order:02d}_{title}.{meta['format']}"


# ---------------------------------------------------------------------------
# Markdown / TXT
# ---------------------------------------------------------------------------

def render_markdown(meta, body):
    lines = [
        f"# {meta['title']}",
        "",
        "| 项目 | 内容 |",
        "|---|---|",
        f"| 文件编号 | {meta.get('doc_no', '')} |",
        f"| 版本 | {meta.get('version', '')} |",
        f"| 生效日期 | {meta.get('effective_date', '')} |",
        f"| 编制部门 | {meta.get('department', '')} |",
        f"| 密级 | {meta.get('classification', '内部')} |",
        "",
        "---",
        "",
        body.rstrip(),
        "",
    ]
    return "\n".join(lines)


def strip_inline_md(s: str) -> str:
    s = re.sub(r"\*\*(.+?)\*\*", r"\1", s)
    s = re.sub(r"`(.+?)`", r"\1", s)
    return s


def render_txt(meta, body):
    out = []
    out.append(meta["title"])
    out.append("=" * 60)
    out.append(f"文件编号：{meta.get('doc_no', '')}")
    out.append(f"版    本：{meta.get('version', '')}")
    out.append(f"生效日期：{meta.get('effective_date', '')}")
    out.append(f"编制部门：{meta.get('department', '')}")
    out.append(f"密    级：{meta.get('classification', '内部')}")
    out.append(f"编制单位：{COMPANY}")
    out.append("=" * 60)
    out.append("")
    in_table = False
    for raw in body.splitlines():
        line = raw.rstrip()
        if line.startswith("|") and line.endswith("|"):
            cells = [strip_inline_md(c.strip()) for c in line.strip("|").split("|")]
            if all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c):
                continue
            out.append(" | ".join(cells))
            in_table = True
            continue
        if in_table and not line.strip():
            out.append("")
            in_table = False
        if line.startswith("## "):
            out.append("")
            out.append(line[3:].strip())
            out.append("-" * 48)
        elif line.startswith("### "):
            out.append("")
            out.append(line[4:].strip())
        elif line.startswith("- "):
            out.append("· " + strip_inline_md(line[2:].strip()))
        else:
            out.append(strip_inline_md(line))
    return "\n".join(out).strip() + "\n"


# ---------------------------------------------------------------------------
# DOCX
# ---------------------------------------------------------------------------

def set_run_font(run, name="宋体", size=10.5, bold=None, color=None):
    run.font.name = name
    run._element.get_or_add_rPr()
    rPr = run._element.rPr
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    rFonts.set(qn("w:eastAsia"), name)
    rFonts.set(qn("w:ascii"), name)
    rFonts.set(qn("w:hAnsi"), name)
    run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if color:
        run.font.color.rgb = RGBColor.from_string(color)


def add_bold_runs(paragraph, text, name="宋体", size=10.5):
    parts = re.split(r"(\*\*.+?\*\*)", text)
    for part in parts:
        if not part:
            continue
        bold = part.startswith("**") and part.endswith("**")
        content = part[2:-2] if bold else part
        content = re.sub(r"`(.+?)`", r"\1", content)
        run = paragraph.add_run(content)
        set_run_font(run, name=name, size=size, bold=bold if bold else None)


def shade_cell(cell, fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    tcPr.append(shd)


def set_cell_text(cell, text, bold=False, size=9.5):
    cell.text = ""
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(1)
    p.paragraph_format.space_after = Pt(1)
    add_bold_runs(p, text, name="宋体", size=size)
    if bold:
        for r in p.runs:
            r.bold = True


def add_page_number_footer(section, meta):
    footer = section.footer
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run(f"{COMPANY} · {meta.get('doc_no', '')} · 第 ")
    set_run_font(run, name="宋体", size=8.5, color="666666")
    run2 = p.add_run()
    set_run_font(run2, name="宋体", size=8.5, color="666666")
    fld1 = OxmlElement("w:fldChar"); fld1.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText"); instr.set(qn("xml:space"), "preserve"); instr.text = "PAGE"
    fld2 = OxmlElement("w:fldChar"); fld2.set(qn("w:fldCharType"), "end")
    run2._r.append(fld1); run2._r.append(instr); run2._r.append(fld2)
    run3 = p.add_run(" 页")
    set_run_font(run3, name="宋体", size=8.5, color="666666")


def render_docx(meta, body, out_path: Path):
    doc = Document()
    section = doc.sections[0]
    section.page_width = Cm(21.0)
    section.page_height = Cm(29.7)
    section.top_margin = Cm(2.2)
    section.bottom_margin = Cm(2.0)
    section.left_margin = Cm(2.4)
    section.right_margin = Cm(2.2)

    normal = doc.styles["Normal"]
    normal.font.name = "宋体"
    normal.font.size = Pt(10.5)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), "宋体")
    normal.paragraph_format.line_spacing = 1.5

    header = section.header.paragraphs[0]
    header.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hr = header.add_run(f"{COMPANY}　|　{meta.get('classification', '内部')}")
    set_run_font(hr, name="宋体", size=8.5, color="777777")
    add_page_number_footer(section, meta)

    # Title
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(10)
    r = p.add_run(meta["title"])
    set_run_font(r, name="黑体", size=20, bold=True)

    # Metadata table
    meta_rows = [
        ("文件编号", meta.get("doc_no", ""), "版本", meta.get("version", "")),
        ("生效日期", meta.get("effective_date", ""), "编制部门", meta.get("department", "")),
        ("密级", meta.get("classification", "内部"), "编制单位", COMPANY),
    ]
    table = doc.add_table(rows=len(meta_rows), cols=4)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, row in enumerate(meta_rows):
        for j, val in enumerate(row):
            cell = table.cell(i, j)
            set_cell_text(cell, val, bold=(j % 2 == 0), size=9.5)
            if j % 2 == 0:
                shade_cell(cell, "EAF1F8")
    doc.add_paragraph()

    lines = body.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].rstrip()
        if not line.strip():
            i += 1
            continue
        if line.startswith("|") and line.endswith("|"):
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|") and lines[i].strip().endswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c):
                    rows.append(cells)
                i += 1
            if rows:
                ncols = max(len(r) for r in rows)
                tbl = doc.add_table(rows=len(rows), cols=ncols)
                tbl.style = "Table Grid"
                tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
                for ri, row in enumerate(rows):
                    for ci in range(ncols):
                        val = row[ci] if ci < len(row) else ""
                        cell = tbl.cell(ri, ci)
                        set_cell_text(cell, val, bold=(ri == 0), size=9)
                        if ri == 0:
                            shade_cell(cell, "DCE8F5")
                doc.add_paragraph()
            continue
        if line.startswith("### "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(8)
            p.paragraph_format.space_after = Pt(4)
            r = p.add_run(line[4:].strip())
            set_run_font(r, name="黑体", size=12, bold=True)
        elif line.startswith("## "):
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(12)
            p.paragraph_format.space_after = Pt(6)
            r = p.add_run(line[3:].strip())
            set_run_font(r, name="黑体", size=14, bold=True, color="1F3864")
        elif line.startswith("- "):
            p = doc.add_paragraph(style="List Bullet")
            p.paragraph_format.line_spacing = 1.5
            add_bold_runs(p, line[2:].strip(), size=10.5)
        elif re.match(r"^\d+\.\s+", line):
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Pt(21)
            p.paragraph_format.line_spacing = 1.5
            add_bold_runs(p, line.strip(), size=10.5)
        else:
            p = doc.add_paragraph()
            p.paragraph_format.first_line_indent = Pt(21)
            p.paragraph_format.line_spacing = 1.5
            p.paragraph_format.space_after = Pt(3)
            add_bold_runs(p, line.strip(), size=10.5)
        i += 1

    doc.core_properties.title = meta["title"]
    doc.core_properties.author = meta.get("department", COMPANY)
    doc.core_properties.subject = meta.get("doc_no", "")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out_path))


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------

PDF_CSS = """
@page {
  size: A4;
  margin: 20mm 17mm 19mm 19mm;
  @top-center {
    content: "%(company)s  ·  %(classification)s";
    font-family: "%(font)s", sans-serif;
    font-size: 8.5pt;
    color: #6b7280;
  }
  @bottom-center {
    content: "%(doc_no)s  ·  第 " counter(page) " 页 / 共 " counter(pages) " 页";
    font-family: "%(font)s", sans-serif;
    font-size: 8.5pt;
    color: #6b7280;
  }
}
html, body {
  font-family: "%(font)s", sans-serif;
  font-size: 10.5pt;
  line-height: 1.75;
  color: #111827;
}
h1.doc-title {
  font-size: 21pt;
  text-align: center;
  margin: 8mm 0 5mm 0;
  letter-spacing: 1px;
  color: #0f172a;
}
table.meta {
  width: 100%%;
  border-collapse: collapse;
  margin: 0 0 8mm 0;
  font-size: 9.5pt;
}
table.meta td {
  border: 1px solid #cbd5e1;
  padding: 5px 8px;
}
table.meta td.k {
  background: #eaf1f8;
  font-weight: bold;
  width: 15%%;
  white-space: nowrap;
}
table.meta td.v { width: 35%%; }
h2 {
  font-size: 14pt;
  color: #1f3864;
  margin: 7mm 0 2.5mm 0;
  padding-bottom: 1.5mm;
  border-bottom: 1px solid #cbd5e1;
  page-break-after: avoid;
}
h3 {
  font-size: 12pt;
  color: #1e3a5f;
  margin: 4mm 0 1.5mm 0;
  page-break-after: avoid;
}
p {
  margin: 0 0 2.2mm 0;
  text-align: justify;
}
p.body-p { text-indent: 2em; }
ul, ol { margin: 1mm 0 2.5mm 0; padding-left: 1.6em; }
li { margin: 0.8mm 0; }
table.content {
  width: 100%%;
  border-collapse: collapse;
  margin: 2.5mm 0 4mm 0;
  font-size: 8.8pt;
  line-height: 1.55;
}
table.content th, table.content td {
  border: 1px solid #94a3b8;
  padding: 4px 6px;
  vertical-align: top;
  word-break: break-word;
}
table.content th {
  background: #dce8f5;
  font-weight: bold;
  text-align: left;
}
table.content tr { page-break-inside: avoid; }
strong { color: #0f172a; }
blockquote { margin: 2mm 0; padding: 2mm 4mm; border-left: 3px solid #93c5fd; background: #f5f9ff; }
"""


def render_pdf(meta, body, out_path: Path):
    md_html = markdown.markdown(body, extensions=["tables", "sane_lists"])
    # Give markdown tables a class and add indentation to plain paragraphs.
    md_html = md_html.replace("<table>", '<table class="content">')
    md_html = re.sub(r"<p>(?!<)", '<p class="body-p">', md_html)
    meta_cells = [
        ("文件编号", meta.get("doc_no", ""), "版本", meta.get("version", "")),
        ("生效日期", meta.get("effective_date", ""), "编制部门", meta.get("department", "")),
        ("密级", meta.get("classification", "内部"), "编制单位", COMPANY),
    ]
    rows = []
    for a, b, c, d in meta_cells:
        rows.append(f'<tr><td class="k">{a}</td><td class="v">{b}</td><td class="k">{c}</td><td class="v">{d}</td></tr>')
    html_doc = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>{meta['title']}</title>
<style>{PDF_CSS % {'font': FONT_CJK, 'company': COMPANY, 'classification': meta.get('classification', '内部'), 'doc_no': meta.get('doc_no', '')}}</style>
</head><body>
<h1 class="doc-title">{meta['title']}</h1>
<table class="meta">{''.join(rows)}</table>
{md_html}
</body></html>"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    HTML(string=html_doc).write_pdf(str(out_path))


def main():
    sources = sorted(SRC_DIR.glob("*.md"))
    if not sources:
        raise SystemExit("no source docs found")
    out_dirs = {
        "制度文档": OUT_ROOT / "制度文档",
        "技术材料": OUT_ROOT / "技术材料",
    }
    for d in out_dirs.values():
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)

    manifest = []
    for src in sources:
        meta, body = parse_source(src)
        out_name = doc_filename(meta)
        out_path = out_dirs[meta["type"]] / out_name
        fmt = meta["format"].lower()
        if fmt == "md":
            out_path.write_text(render_markdown(meta, body), encoding="utf-8")
        elif fmt == "txt":
            out_path.write_text(render_txt(meta, body), encoding="utf-8")
        elif fmt == "docx":
            render_docx(meta, body, out_path)
        elif fmt == "pdf":
            render_pdf(meta, body, out_path)
        else:
            raise SystemExit(f"unsupported format {fmt} for {src}")
        manifest.append({
            "序号": int(meta["order"]),
            "类型": meta["type"],
            "格式": fmt,
            "标题": meta["title"],
            "文件编号": meta.get("doc_no", ""),
            "版本": meta.get("version", ""),
            "生效日期": meta.get("effective_date", ""),
            "编制部门": meta.get("department", ""),
            "文件名": out_name,
            "相对路径": str(out_path.relative_to(OUT_ROOT)),
            "字节数": out_path.stat().st_size,
            "正文字符数": len(body),
        })
        print(f"[ok] {out_path.relative_to(ROOT)} ({out_path.stat().st_size} bytes)")

    manifest.sort(key=lambda x: x["序号"])
    csv_path = OUT_ROOT / "manifest.csv"
    with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(manifest[0].keys()))
        writer.writeheader()
        writer.writerows(manifest)
    print(f"[ok] {csv_path.relative_to(ROOT)} ({len(manifest)} docs)")


if __name__ == "__main__":
    main()
