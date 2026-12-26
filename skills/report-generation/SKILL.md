---
name: report-generation
description: "整体测评报告生成与模板管理流程。当用户要求生成报告、整体报告、最终报告、导出报告，询问报告模板、编辑或自定义报告格式，或需要产出测评最终交付物时使用。"
license: "Internal assessment workflow"
---

# 整体测评报告生成

## 适用场景
- 用户要求“生成报告 / 整体报告 / 最终报告 / 导出报告 / 出报告”；
- 用户询问“有哪些报告模板 / 用哪个模板 / 报告格式怎么改 / 如何自定义报告”；
- 用户需要基于已有测评记录产出最终交付物，或在报告页面预览、编辑、下载报告；
- 测评记录基本齐全，需要汇总为整体报告。

## 核心认知
- **最终交付物是整体测评报告**；逐条测评记录（AssessmentRecord）是报告的明细数据与证据来源，不是最终产品。
- 报告由可自定义的报告模板（Go `text/template` + Markdown）渲染生成，按项目归档（继承 `project_id`）。
- 报告内容必须完全来源于已保存的测评记录及其证据，禁止编造不存在的发现、结论、风险或证据。

## 内置报告模板
| 模板 ID | 说明 |
| --- | --- |
| `builtin-report-standard` | 标准完整版（默认） |
| `builtin-report-djbh` | 等保专用版 |
| `builtin-report-brief` | 精简摘要版 |
| `builtin-report-djbh-level1/2/3` | 等保一级/二级/三级专用模板 |
| `builtin-report-gbt45577` | 数据安全风险评估报告模板 |
| `builtin-report-gbt43697` | 数据分类分级评估报告模板 |
| `builtin-report-gbt39786` | 密码应用安全性评估报告模板 |
| `builtin-report-pipl` | 个人信息保护合规评估报告模板 |
| `builtin-report-pipl-audit` | 个人信息保护合规审计报告模板 |
| `builtin-report-data-security-law` | 数据安全合规评估报告模板 |
| `builtin-report-cybersecurity-law` | 网络安全合规评估报告模板 |
| `builtin-report-crossborder` | 数据出境安全评估报告模板 |

所有内置模板均可在“报告”页面编辑或复制成公司专用模板。工作台和报告页会按项目绑定标准自动选择对应内置模板，用户也可以手动切换为公司自定义模板。

## 执行步骤

1. **确认记录是否齐全**
   - 调用 `list_assessment_records`（或项目/标准范围）检查记录覆盖情况：总数、已评估数、缺失或失败指标。
   - 记录不完整时，先说明当前覆盖情况，建议用 `generate_standard_records` 并设置 `only_missing=true` 补齐；用户坚持先出报告时需提示报告覆盖范围与局限。
   - 不要跳过记录直接编造报告内容；若记录已存在且用户只要报告，可直接基于已有记录生成。

2. **确认项目、标准与报告模板**
   - 会话已绑定项目/标准时，`generate_project_report` 会自动填充 `project_id`、`standard_id` 等默认值；未绑定时可询问或在工具参数中指定。
   - 调用 `list_report_templates` 查看可用模板（ID、名称、说明）。
   - 用户未指定模板时默认使用 `builtin-report-standard`；等保场景可建议 `builtin-report-djbh`；只要摘要时可用 `builtin-report-brief`。
   - 若用户希望自定义版式，说明可在“报告”页面创建/复制/编辑模板，或先选择最接近的模板生成后再在报告预览中编辑。

3. **生成整体报告**
   - 调用 `generate_project_report`，参数：`{project_id?, standard_id?, template_id?, title?, report_date?}`，未提供的字段由工具按会话/项目默认值自动填充。
   - 工具会基于已有测评记录渲染模板并保存报告，返回报告摘要（标题、模板、统计等）。
   - 同一项目可多次生成（如更换模板、补充记录后重生成）；生成前向用户说明将使用哪些记录与模板。

4. **核对报告内容与模板效果**
   - 检查返回摘要：记录总数、已评估数/覆盖率、结论分布（符合/部分符合/不符合/不适用）、风险分布（高/中/低）、关键发现、差距与整改建议。
   - 不向用户转储整份报告正文；如用户需要，可在“报告”页面查看完整内容。
   - 若用户反馈某段内容不符合预期，通常是模板排版或记录内容问题：模板问题在报告页面编辑模板；记录问题回到测评记录修改后重新生成。

5. **汇总与指引**
   - 向用户汇报：报告标题、所用模板、项目与标准、覆盖率与统计摘要、保存结果。
   - 提示查看与导出路径：“报告”页面（`#/reports`）可预览、编辑报告并下载 Markdown / HTML；也可在“项目”页面点击“生成报告”、在“测评/评估”页面点击“生成整体报告”。
   - 如环境提供 `list_reports`，可用于查看已生成报告清单。

## 自定义报告模板工作流
1. 进入“报告”页面（`#/reports`）的模板管理区，可查看内置模板、新建模板、复制内置模板或编辑现有模板。
2. 模板为 Go `text/template` + Markdown；保存后即可在生成报告时通过 `template_id` 选用。
3. 常用数据变量：
   - 基础信息：`{{.Title}}`、`{{.ProjectName}}`、`{{.ProjectDescription}}`、`{{.StandardName}}`、`{{.TemplateName}}`、`{{.ReportDate}}`、`{{.GeneratedAt}}`
   - 统计：`{{.Stats.Total}}`、`{{.Stats.Evaluated}}`、`{{.Stats.Coverage}}`、`{{.Stats.Conform}}`、`{{.Stats.Partial}}`、`{{.Stats.NonConform}}`、`{{.Stats.NotApplicable}}`、`{{.Stats.HighRisk}}`、`{{.Stats.MediumRisk}}`、`{{.Stats.LowRisk}}`
   - 汇总表格/正文：`{{.SummaryTable}}`、`{{.ConclusionStatsTable}}`、`{{.RiskTable}}`、`{{.RecordsOverviewTable}}`、`{{.ExecutiveSummary}}`、`{{.KeyFindings}}`、`{{.GapSummary}}`、`{{.RecommendationSummary}}`、`{{.EvidenceAppendix}}`
   - 明细循环：`{{range .Records}}`（Clause、IndicatorTitle、Requirement、Conclusion、RiskLevel、Analysis、RecordText、GapsText、RecommendationsText、UpdatedAt）、`{{range .Evidence}}`（Clause、IndicatorTitle、Ref、Source、Location、Quote、Supports）、`{{range .AllGaps}}`、`{{range .AllRecommendations}}`
   - 函数：`join`、`default`、`add`、`sub`、`pct`、`lower`、`upper`、`indent`
4. 模板中不要硬编码项目名称、标准名称或统计数字，应使用变量以保证复用。

## 公司/机构定制（报告格式、注意事项等）
不同公司通常有各自的封面、报告编号、密级、免责声明、章节顺序、落款签章、注意事项和内部术语。可按以下方式融入：
1. **报告格式/封面/注意事项**：在“报告”页面复制最接近的内置模板，新建公司专用模板；模板是 Go `text/template` + Markdown，可在其中静态写入公司名称、报告编号占位、密级、免责声明、注意事项、固定章节、审批/签章区和页脚；动态项目数据继续使用模板变量。
2. **评估流程/注意事项**：在“技能”页面新建或编辑公司专用 Skill，写入公司评估流程、证据要求、报告口径和禁止事项；在“智能体”页面创建公司专用智能体，配置角色说明、关联技能、标准类型和 MCP 服务。
3. **公司标准/行业标准**：在“标准库”页面上传公司标准或行业标准，项目和测评记录按该标准生成。
4. **选择模板**：生成报告时由用户选择公司模板；如需长期默认使用某公司模板，可在项目工作台报告步骤选择或说明由管理员在模板/流程中固化。AI 可协助起草模板文本和公司注意事项，但模板/技能的保存与启用以页面操作为准。
5. **公司注意事项落地**：模板中写“本报告使用须知/免责声明/公司内部复核要求”；Skill/智能体中写“证据必须由客户提供/禁止使用某表述/报告需经内部三级复核”等，AI 后续按已配置规则执行。

## 禁止事项
- 禁止在记录缺失或未检索证据时编造报告内容、统计、风险或证据。
- 禁止把标准要求原文或模型推测当作报告中的测评发现。
- 禁止向用户输出与任务无关的寒暄或大段原始 JSON。
- 禁止在未告知用户模板与覆盖范围的情况下声称报告为“完整测评结论”。
