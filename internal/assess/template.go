package assess

import _ "embed"

//go:embed templates/assessment_record.md
var assessmentRecordTemplate string

// RecordTemplate returns the markdown template for a formal assessment record.
func RecordTemplate() string {
	return assessmentRecordTemplate
}

// SystemPromptWithTemplate returns the assessment system prompt extended with
// the record template and formatting instructions.
func SystemPromptWithTemplate() string {
	return AssessmentSystemPrompt + "\n\n【测评记录模板】\n" + RecordTemplate() + "\n\n要求：JSON 的 record 字段必须严格按照上述模板章节输出，保留全部标题；没有内容的章节写“未见相关材料”或“无”，不要省略章节。"
}
