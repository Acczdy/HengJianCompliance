# 整体测评报告生成（参考文档）

> 最终交付物是**整体测评报告**。逐条测评记录（`AssessmentRecord`）是报告的明细数据与证据来源，由可自定义的报告模板（Go `text/template` + Markdown）汇总渲染为整体报告。
> 相关技能：`skills/report-generation/SKILL.md`；对话系统提示词：`internal/prompts/prompts.go`（`BaseSystemPrompt`）与 `prompts/system-chat.md`。

## 一、整体流程

1. **确认记录完整**
   - 调用 `list_assessment_records` 核对当前项目/标准下的记录：总数、已评估数、缺失或失败指标。
   - 记录不完整时，调用 `generate_standard_records` 并设置 `only_missing=true` 补齐；或明确告知用户报告仅覆盖已评估指标。
2. **选择项目、标准与模板**
   - 会话绑定项目/标准时，`generate_project_report` 自动填充 `project_id`、`standard_id` 等默认参数。
   - 调用 `list_report_templates` 查看模板清单（ID、名称、说明）。
   - 未指定模板 → 默认 `builtin-report-standard`；等保场景可选用 `builtin-report-djbh`；精简摘要用 `builtin-report-brief`。
3. **生成报告**
   - 调用 `generate_project_report`，参数：`{project_id?, standard_id?, template_id?, title?, report_date?}`。
   - 未提供的字段由工具按会话/项目默认值填充；报告继承 `project_id` 并保存，返回报告摘要。
4. **核对报告**
   - 检查返回摘要：记录总数、已评估数、覆盖率、结论分布、风险分布、关键发现、差距与整改建议。
   - 不向用户转储整份报告正文；如内容不符合预期，区分是模板排版问题（编辑模板）还是记录内容问题（修改记录后重新生成）。
5. **汇报与出口**
   - 汇报报告标题、所用模板、项目与标准、覆盖率与统计摘要、保存结果。
   - 指引用户在“报告”页面（`#/reports`）预览、编辑、下载 Markdown / HTML；也可在“项目”页面点击“生成报告”、在“测评/评估”页面点击“生成整体报告”。
   - 如提供 `list_reports`，可查看已生成报告清单。

## 二、工具说明

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `list_report_templates` | 查看可用报告模板（内置 + 自定义） | 无 |
| `generate_project_report` | 基于已保存测评记录生成并保存整体报告 | `project_id?`、`standard_id?`、`template_id?`、`title?`、`report_date?` |
| `list_reports`（可选） | 查看已生成报告清单 | — |
| `list_assessment_records` | 检查记录覆盖与统计（生成前） | 项目/标准/筛选参数 |
| `generate_standard_records` | 以 `only_missing=true` 补齐缺失记录 | 标准、范围、`only_missing` |

要点：
- 项目、标准、报告日期未指定时自动使用会话/项目默认值，无需手工传参。
- 报告必须基于已保存记录；禁止编造发现、结论、风险或证据。
- 记录补充、证据更新或标准切换后，建议重新生成报告以保持一致性。

## 三、内置报告模板

| 模板 ID | 名称/用途 | 特点 |
| --- | --- | --- |
| `builtin-report-standard` | 标准完整版（默认） | 适合通用标准测评，含统计、关键发现、差距、整改与证据附录 |
| `builtin-report-djbh` | 等保专用版 | 面向等保2.0 三级测评，突出控制领域与高风险项 |
| `builtin-report-brief` | 精简摘要版 | 适合汇报摘要，突出统计与关键结论 |

三个内置模板均可在“报告”页面编辑；用户也可新建、复制、编辑自定义模板。

## 四、报告模板变量（Go `text/template`）

基础信息：
- `{{.Title}}` 报告标题
- `{{.ProjectName}}` 项目名称
- `{{.ProjectDescription}}` 项目描述
- `{{.StandardName}}` 标准名称
- `{{.TemplateName}}` 模板名称
- `{{.ReportDate}}` 报告日期
- `{{.GeneratedAt}}` 生成时间

统计：
- `{{.Stats.Total}}` 指标总数
- `{{.Stats.Evaluated}}` 已评估数
- `{{.Stats.Coverage}}` 覆盖率
- `{{.Stats.Conform}}` 符合数
- `{{.Stats.Partial}}` 部分符合数
- `{{.Stats.NonConform}}` 不符合数
- `{{.Stats.NotApplicable}}` 不适用数
- `{{.Stats.HighRisk}}` 高风险数
- `{{.Stats.MediumRisk}}` 中风险数
- `{{.Stats.LowRisk}}` 低风险数

预生成内容与表格：
- `{{.SummaryTable}}` 测评结果汇总表
- `{{.ConclusionStatsTable}}` 结论统计表
- `{{.RiskTable}}` 风险等级统计/风险清单表
- `{{.RecordsOverviewTable}}` 记录概览表
- `{{.ExecutiveSummary}}` 总体概述
- `{{.KeyFindings}}` 关键发现
- `{{.GapSummary}}` 差距汇总
- `{{.RecommendationSummary}}` 整改建议汇总
- `{{.EvidenceAppendix}}` 证据附录

明细循环：
- `{{range .Records}}`，字段：`Clause`、`IndicatorTitle`、`Requirement`、`Conclusion`、`RiskLevel`、`Analysis`、`RecordText`、`GapsText`、`RecommendationsText`、`UpdatedAt`
- `{{range .Evidence}}`，字段：`Clause`、`IndicatorTitle`、`Ref`、`Source`、`Location`、`Quote`、`Supports`
- `{{range .AllGaps}}` 全部差距项
- `{{range .AllRecommendations}}` 全部整改建议项

模板函数：
- `join`：拼接列表
- `default`：缺省值
- `add` / `sub`：数值加减
- `pct`：百分比格式化
- `lower` / `upper`：大小写转换
- `indent`：多行缩进，便于嵌套 Markdown

## 五、自定义报告模板工作流

1. 进入“报告”页面（`#/reports`）的模板管理区。
2. 查看内置模板，执行“新建模板”“复制模板”或“编辑模板”。
3. 模板内容为 Markdown 文本，使用 Go `text/template` 语法与上述变量；不要硬编码项目名、标准名或统计数字。
4. 保存模板后，生成报告时通过 `template_id` 选用；对话中可先用 `list_report_templates` 确认自定义模板已出现在列表中。
5. 模板渲染失败（语法错误、字段不存在）时，检查变量名与 `{{range}}` / `{{end}}` 配对，并确认字段名称来自上述变量清单；如问题来自记录内容，则回到测评记录修改后重新生成。

## 六、报告内容规则

- 结论只用：符合、部分符合、不符合、不适用；风险等级用高/中/低。
- 报告应体现：覆盖率、结论分布、风险分布、关键发现、主要差距、整改建议、证据追溯（条款号、指标名称、证据来源与位置）。
- 严禁编造不存在的发现、结论、风险、文件或证据；无证据项在记录中已写明“未见相关材料”，报告应如实反映。
- 报告生成后不向用户转储全文；应汇报摘要并指引在“报告”页面查看、编辑与下载 Markdown / HTML。
