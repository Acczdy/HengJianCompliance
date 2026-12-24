package model

import "time"

type ProviderConfig struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Protocol        string   `json:"protocol"` // openai | openai-responses | anthropic
	BaseURL         string   `json:"base_url"`
	APIKey          string   `json:"api_key,omitempty"`
	Model           string   `json:"model"`
	Temperature     *float64 `json:"temperature,omitempty"`
	MaxTokens       int      `json:"max_tokens,omitempty"`
	ContextWindow   int      `json:"context_window,omitempty"`
	ThinkingType    string   `json:"thinking_type,omitempty"`
	ReasoningEffort string   `json:"reasoning_effort,omitempty"`
	MaxTokensField  string   `json:"max_tokens_field,omitempty"`
	KeepRecent      int      `json:"keep_recent,omitempty"`
	ContextPreset   string   `json:"context_preset,omitempty"`
}

type AppConfig struct {
	ActiveProviderID  string           `json:"active_provider_id"`
	Providers         []ProviderConfig `json:"providers"`
	SystemPromptExtra string           `json:"system_prompt_extra,omitempty"`
	// SensitiveSanitize controls whether secrets/PII in tool results and model
	// inputs are transformed before reaching the LLM. Nil means enabled (default).
	SensitiveSanitize *bool `json:"sensitive_sanitize,omitempty"`
	// SensitiveRuleIDs selects which masking rules are active. Nil means all
	// default rules; a non-nil empty slice disables every rule.
	SensitiveRuleIDs []string `json:"sensitive_rule_ids"`
}

// SensitiveRule describes a masking rule exposed by the sensitive gateway.
// Built-in rules are implemented by the masking engine; a built-in rule may
// carry user-edited metadata (Overridden). Custom rules are regex based.
type SensitiveRule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Example     string    `json:"example,omitempty"`
	Pattern     string    `json:"pattern,omitempty"`
	Replacement string    `json:"replacement,omitempty"`
	Builtin     bool      `json:"builtin,omitempty"`
	Overridden  bool      `json:"overridden,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitempty"`
	UpdatedAt   time.Time `json:"updated_at,omitempty"`
}

// SensitiveRuleSet is the persisted user customization layer on top of the
// built-in sensitive rules.
type SensitiveRuleSet struct {
	Custom         []SensitiveRule          `json:"custom,omitempty"`
	Overrides      map[string]SensitiveRule `json:"overrides,omitempty"`
	HiddenBuiltins []string                 `json:"hidden_builtins,omitempty"`
}

// SensitiveSanitizeEnabled returns the effective sensitive-data transformation
// switch. It defaults to true for legacy configs that do not set the field.
func SensitiveSanitizeEnabled(cfg AppConfig) bool {
	if cfg.SensitiveSanitize == nil {
		return true
	}
	return *cfg.SensitiveSanitize
}

type Indicator struct {
	ID               string `json:"id"`
	StandardID       string `json:"standard_id,omitempty"`
	Clause           string `json:"clause"`
	Title            string `json:"title"`
	Requirement      string `json:"requirement"`
	TestMethod       string `json:"test_method,omitempty"`
	EvidenceRequired string `json:"evidence_required,omitempty"`
	Category         string `json:"category,omitempty"`
	Level            string `json:"level,omitempty"`
	Notes            string `json:"notes,omitempty"`
	Source           string `json:"source,omitempty"`
	Order            int    `json:"order"`
}

type StandardMeta struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Filename       string    `json:"filename"`
	Size           int64     `json:"size"`
	Chars          int       `json:"chars"`
	IndicatorCount int       `json:"indicator_count"`
	Preview        string    `json:"preview,omitempty"`
	Builtin        bool      `json:"builtin,omitempty"`
	StandardType   string    `json:"standard_type,omitempty"`
	Description    string    `json:"description,omitempty"`
	Source         string    `json:"source,omitempty"`
	Version        string    `json:"version,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type Standard struct {
	StandardMeta
	Text       string      `json:"text"`
	Indicators []Indicator `json:"indicators"`
}

type EvidenceMeta struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Filename   string    `json:"filename"`
	Type       string    `json:"type"`
	Size       int64     `json:"size"`
	Chars      int       `json:"chars"`
	ChunkCount int       `json:"chunk_count"`
	Preview    string    `json:"preview,omitempty"`
	Source     string    `json:"source,omitempty"` // material_library | chat | project | remote_check
	OwnerID    string    `json:"owner_id,omitempty"`
	ProjectID  string    `json:"project_id,omitempty"`
	SessionID  string    `json:"session_id,omitempty"`
	AssetID    string    `json:"asset_id,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type Chunk struct {
	Index int    `json:"index"`
	Text  string `json:"text"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

type EvidenceDoc struct {
	EvidenceMeta
	Text   string  `json:"text"`
	Chunks []Chunk `json:"chunks"`
}

type EvidenceRef struct {
	Ref        string `json:"ref,omitempty"`
	DocID      string `json:"doc_id,omitempty"`
	Source     string `json:"source"`
	Location   string `json:"location"`
	Quote      string `json:"quote"`
	Supports   string `json:"supports,omitempty"`
	ChunkIndex int    `json:"chunk_index,omitempty"`
}

type AssessmentRecord struct {
	ID              string        `json:"id"`
	OwnerID         string        `json:"owner_id,omitempty"`
	ProjectID       string        `json:"project_id,omitempty"`
	ProjectName     string        `json:"project_name,omitempty"`
	StandardID      string        `json:"standard_id"`
	StandardName    string        `json:"standard_name"`
	IndicatorID     string        `json:"indicator_id"`
	IndicatorTitle  string        `json:"indicator_title"`
	Clause          string        `json:"clause"`
	Requirement     string        `json:"requirement"`
	Conclusion      string        `json:"conclusion"` // 符合 | 部分符合 | 不符合 | 不适用
	Analysis        string        `json:"analysis"`
	Evidence        []EvidenceRef `json:"evidence"`
	Gaps            []string      `json:"gaps"`
	Recommendations []string      `json:"recommendations"`
	RecordText      string        `json:"record_text"`
	RiskLevel       string        `json:"risk_level,omitempty"`
	Confidence      float64       `json:"confidence,omitempty"`
	Model           string        `json:"model,omitempty"`
	Provider        string        `json:"provider,omitempty"`
	CreatedAt       time.Time     `json:"created_at"`
	UpdatedAt       time.Time     `json:"updated_at"`
}

type Project struct {
	ID           string   `json:"id"`
	OwnerID      string   `json:"owner_id,omitempty"`
	SharedWith   []string `json:"shared_with,omitempty"`
	Name         string   `json:"name"`
	Description  string   `json:"description,omitempty"`
	StandardID   string   `json:"standard_id,omitempty"`
	StandardName string   `json:"standard_name,omitempty"`
	DocIDs       []string `json:"doc_ids,omitempty"`
	// SensitiveSanitize overrides the global switch for this project; nil means
	// inherit the global setting.
	SensitiveSanitize *bool `json:"sensitive_sanitize,omitempty"`
	// SensitiveRuleIDs overrides the global rule selection when non-empty.
	SensitiveRuleIDs []string  `json:"sensitive_rule_ids,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type ProjectSummary struct {
	Project
	EvidenceCount       int            `json:"evidence_count"`
	RecordCount         int            `json:"record_count"`
	RecordsByConclusion map[string]int `json:"records_by_conclusion"`
	SessionCount        int            `json:"session_count"`
	AssetCount          int            `json:"asset_count"`
	AssetsByStatus      map[string]int `json:"assets_by_status,omitempty"`
}

type SessionMeta struct {
	ID           string    `json:"id"`
	OwnerID      string    `json:"owner_id,omitempty"`
	Title        string    `json:"title"`
	ProjectID    string    `json:"project_id,omitempty"`
	AssetID      string    `json:"asset_id,omitempty"`
	StandardID   string    `json:"standard_id,omitempty"`
	DocIDs       []string  `json:"doc_ids,omitempty"`
	ProviderID   string    `json:"provider_id,omitempty"`
	AgentID      string    `json:"agent_id,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	MessageCount int       `json:"message_count"`
}

// AgentProfile describes a conversational agent persona: its role prompt,
// associated skills/MCP servers, preferred standard types and quick prompts.
type AgentProfile struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Icon          string    `json:"icon,omitempty"`
	Description   string    `json:"description"`
	RolePrompt    string    `json:"role_prompt"`
	SkillIDs      []string  `json:"skill_ids"`
	MCPServers    []string  `json:"mcp_servers,omitempty"`
	StandardTypes []string  `json:"standard_types,omitempty"`
	QuickPrompts  []string  `json:"quick_prompts,omitempty"`
	Builtin       bool      `json:"builtin"`
	Overridden    bool      `json:"overridden,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type MCPServerConfig struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Command     string            `json:"command"`
	Args        []string          `json:"args,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	Enabled     bool              `json:"enabled"`
	Builtin     bool              `json:"builtin,omitempty"`
}

type MCPToolInfo struct {
	Server      string `json:"server"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type MCPServerStatus struct {
	MCPServerConfig
	Running bool          `json:"running"`
	Error   string        `json:"error,omitempty"`
	Tools   []MCPToolInfo `json:"tools"`
}

type MemoryItem struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Type        string    `json:"type"`
	Content     string    `json:"content"`
	Path        string    `json:"path,omitempty"`
	ModTime     time.Time `json:"mod_time"`
}

type Stats struct {
	Projects            int            `json:"projects"`
	Assets              int            `json:"assets"`
	AssetCheckRuns      int            `json:"asset_check_runs"`
	Standards           int            `json:"standards"`
	Indicators          int            `json:"indicators"`
	EvidenceDocs        int            `json:"evidence_docs"`
	EvidenceChunks      int            `json:"evidence_chunks"`
	Records             int            `json:"records"`
	RecordsByConclusion map[string]int `json:"records_by_conclusion"`
	Reports             int            `json:"reports"`
	Sessions            int            `json:"sessions"`
	Skills              int            `json:"skills"`
	MCPServers          int            `json:"mcp_servers"`
	MCPRunning          int            `json:"mcp_running"`
}

// ReportTemplate is a customizable Markdown report template written in Go
// text/template syntax. Templates are rendered against the overall assessment
// data collected from per-indicator AssessmentRecords.
type ReportTemplate struct {
	ID             string    `json:"id"`
	OwnerID        string    `json:"owner_id,omitempty"`
	Name           string    `json:"name"`
	Description    string    `json:"description,omitempty"`
	Content        string    `json:"content"`
	Builtin        bool      `json:"builtin,omitempty"`
	BuiltinVersion int       `json:"builtin_version,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// Report is a generated overall assessment report (rendered Markdown), grouped
// by project or, for ad-hoc assessments, by standard.
type Report struct {
	ID                  string         `json:"id"`
	OwnerID             string         `json:"owner_id,omitempty"`
	ProjectID           string         `json:"project_id,omitempty"`
	ProjectName         string         `json:"project_name,omitempty"`
	StandardID          string         `json:"standard_id,omitempty"`
	StandardName        string         `json:"standard_name,omitempty"`
	TemplateID          string         `json:"template_id"`
	TemplateName        string         `json:"template_name"`
	Title               string         `json:"title"`
	Content             string         `json:"content"`
	RecordIDs           []string       `json:"record_ids,omitempty"`
	RecordCount         int            `json:"record_count"`
	RecordsByConclusion map[string]int `json:"records_by_conclusion"`
	RiskCounts          map[string]int `json:"risk_counts"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

// ---------- Asset ledger & remote assessment ----------

// Asset is a server / host configured under a project. Password, PrivateKey
// and Passphrase are server-side secrets: API responses and LLM tools must use
// MaskAsset / AssetLedgerItem so they never leave the backend.
type Asset struct {
	ID            string    `json:"id"`
	ProjectID     string    `json:"project_id"`
	ProjectName   string    `json:"project_name,omitempty"`
	Name          string    `json:"name"`
	Host          string    `json:"host"`
	Port          int       `json:"port"`
	OS            string    `json:"os"` // linux | windows
	AssetType     string    `json:"asset_type,omitempty"`
	DBType        string    `json:"db_type,omitempty"` // mysql | postgresql | redis | mongodb
	Environment   string    `json:"environment,omitempty"`
	Owner         string    `json:"owner,omitempty"`
	Department    string    `json:"department,omitempty"`
	Criticality   string    `json:"criticality,omitempty"`
	Tags          []string  `json:"tags,omitempty"`
	Username      string    `json:"username,omitempty"`
	AuthType      string    `json:"auth_type,omitempty"` // password | key
	Password      string    `json:"password,omitempty"`
	PrivateKey    string    `json:"private_key,omitempty"`
	Passphrase    string    `json:"passphrase,omitempty"`
	HasPassword   bool      `json:"has_password,omitempty"`
	HasPrivateKey bool      `json:"has_private_key,omitempty"`
	Enabled       bool      `json:"enabled"`
	Description   string    `json:"description,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// MaskAsset returns a copy safe for API / LLM / evidence exposure.
func MaskAsset(a Asset) Asset {
	a.HasPassword = a.Password != ""
	a.HasPrivateKey = a.PrivateKey != "" || a.Passphrase != ""
	a.Password = ""
	a.PrivateKey = ""
	a.Passphrase = ""
	return a
}

// CheckDefinition describes one read-only remote check in the catalog.
type CheckDefinition struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Category     string `json:"category"`
	Description  string `json:"description"`
	StandardHint string `json:"standard_hint"`
	RiskLevel    string `json:"risk_level"` // high | medium | low | info
	OS           string `json:"os"`         // linux | windows
}

// AssetCheckResult is the sanitized result of a single remote check.
type AssetCheckResult struct {
	CheckID      string `json:"check_id"`
	Title        string `json:"title"`
	Category     string `json:"category,omitempty"`
	StandardHint string `json:"standard_hint,omitempty"`
	Status       string `json:"status"`   // pass | warn | fail | error | info
	Severity     string `json:"severity"` // high | medium | low | info
	Summary      string `json:"summary"`
	Output       string `json:"output,omitempty"`
	DurationMs   int64  `json:"duration_ms,omitempty"`
}

// AssetCheckRun is one remote assessment run for an asset.
type AssetCheckRun struct {
	ID                string             `json:"id"`
	AssetID           string             `json:"asset_id"`
	AssetName         string             `json:"asset_name,omitempty"`
	AssetHost         string             `json:"asset_host,omitempty"`
	ProjectID         string             `json:"project_id,omitempty"`
	ProjectName       string             `json:"project_name,omitempty"`
	Status            string             `json:"status"` // running | done | failed | canceled
	Trigger           string             `json:"trigger,omitempty"`
	Sanitized         bool               `json:"sanitized"`
	CurrentCheckID    string             `json:"current_check_id,omitempty"`
	CurrentCheckTitle string             `json:"current_check_title,omitempty"`
	Total             int                `json:"total"`
	Completed         int                `json:"completed"`
	Passed            int                `json:"passed"`
	Warnings          int                `json:"warnings"`
	Failed            int                `json:"failed"`
	Errors            int                `json:"errors"`
	Conclusion        string             `json:"conclusion,omitempty"` // 符合 | 部分符合 | 不符合 | 测评异常
	RiskLevel         string             `json:"risk_level,omitempty"`
	Results           []AssetCheckResult `json:"results"`
	EvidenceDocID     string             `json:"evidence_doc_id,omitempty"`
	Error             string             `json:"error,omitempty"`
	StartedAt         time.Time          `json:"started_at"`
	FinishedAt        *time.Time         `json:"finished_at,omitempty"`
	UpdatedAt         time.Time          `json:"updated_at"`
}

// AssetLedgerItem combines an asset with its latest assessment state for the
// asset ledger UI/API. Asset secrets are always masked.
type AssetLedgerItem struct {
	Asset
	AssessmentStatus string         `json:"assessment_status"` // 未测评 | 测评中 | 符合 | 部分符合 | 不符合 | 测评异常
	Progress         int            `json:"progress"`
	Running          bool           `json:"running"`
	Total            int            `json:"total"`
	Completed        int            `json:"completed"`
	Passed           int            `json:"passed"`
	Warnings         int            `json:"warnings"`
	Failed           int            `json:"failed"`
	Errors           int            `json:"errors"`
	CurrentCheck     string         `json:"current_check,omitempty"`
	LastRunID        string         `json:"last_run_id,omitempty"`
	LastCheckedAt    *time.Time     `json:"last_checked_at,omitempty"`
	LastError        string         `json:"last_error,omitempty"`
	RiskCounts       map[string]int `json:"risk_counts,omitempty"`
}

// AssessmentProgress summarizes an in-flight project asset assessment job.
type AssessmentProgress struct {
	Running           bool       `json:"running"`
	JobID             string     `json:"job_id,omitempty"`
	ProjectID         string     `json:"project_id,omitempty"`
	TotalAssets       int        `json:"total_assets"`
	CompletedAssets   int        `json:"completed_assets"`
	CurrentAssetID    string     `json:"current_asset_id,omitempty"`
	CurrentAssetName  string     `json:"current_asset_name,omitempty"`
	CurrentCheckID    string     `json:"current_check_id,omitempty"`
	CurrentCheckTitle string     `json:"current_check_title,omitempty"`
	CompletedChecks   int        `json:"completed_checks"`
	TotalChecks       int        `json:"total_checks"`
	Percent           int        `json:"percent"`
	Label             string     `json:"label,omitempty"`
	StartedAt         *time.Time `json:"started_at,omitempty"`
	FinishedAt        *time.Time `json:"finished_at,omitempty"`
	Error             string     `json:"error,omitempty"`
}

// ---------- Audit ----------

// AuditEvent is a single recorded tool call or sanitize operation.
type AuditEvent struct {
	ID         string         `json:"id"`
	Type       string         `json:"type"` // tool_call | sanitize
	Time       time.Time      `json:"time"`
	ProjectID  string         `json:"project_id,omitempty"`
	SessionID  string         `json:"session_id,omitempty"`
	Name       string         `json:"name,omitempty"`
	Source     string         `json:"source,omitempty"`
	Status     string         `json:"status,omitempty"`
	DurationMs int64          `json:"duration_ms,omitempty"`
	Items      int            `json:"items,omitempty"`
	Rules      map[string]int `json:"rules,omitempty"`
	// Samples holds concise before → after replacement examples per rule ID.
	// Credential-bearing rules never include raw secret values.
	Samples  map[string][]string `json:"samples,omitempty"`
	PrevHash string              `json:"prev_hash,omitempty"`
	Hash     string              `json:"hash,omitempty"`
}

// AuditIntegrity reports the result of validating the tamper-evident audit
// hash chain.
type AuditIntegrity struct {
	Valid      bool      `json:"valid"`
	Total      int       `json:"total"`
	Hashed     int       `json:"hashed"`
	Legacy     int       `json:"legacy"`
	BrokenAt   string    `json:"broken_at,omitempty"`
	Message    string    `json:"message,omitempty"`
	VerifiedAt time.Time `json:"verified_at"`
}

// AuditNameCount aggregates events by tool name or sanitize source.
type AuditNameCount struct {
	Name   string  `json:"name"`
	Count  int     `json:"count"`
	Errors int     `json:"errors,omitempty"`
	AvgMs  float64 `json:"avg_ms,omitempty"`
}

// AuditStats is the aggregated audit view exposed to the settings page.
type AuditStats struct {
	ToolCalls          int              `json:"tool_calls"`
	ToolErrors         int              `json:"tool_errors"`
	ToolAvgMs          float64          `json:"tool_avg_ms"`
	SanitizeEvents     int              `json:"sanitize_events"`
	SanitizeItems      int              `json:"sanitize_items"`
	SanitizeByRule     map[string]int   `json:"sanitize_by_rule"`
	ByTool             []AuditNameCount `json:"by_tool"`
	BySource           []AuditNameCount `json:"by_source"`
	RemoteRuns         int              `json:"remote_runs"`
	RemoteAssets       int              `json:"remote_assets"`
	RemoteByConclusion map[string]int   `json:"remote_by_conclusion"`
	RecentEvents       []AuditEvent     `json:"recent_events"`
	RecentSanitize     []AuditEvent     `json:"recent_sanitize"`
}

// GraphNode / GraphEdge / GraphResponse back the dynamic assessment graph.
type GraphNode struct {
	ID       string         `json:"id"`
	Type     string         `json:"type"` // project | asset | check | category | indicator
	Label    string         `json:"label"`
	Subtitle string         `json:"subtitle,omitempty"`
	Status   string         `json:"status,omitempty"`
	Group    string         `json:"group,omitempty"`
	AssetID  string         `json:"asset_id,omitempty"`
	CheckID  string         `json:"check_id,omitempty"`
	Progress int            `json:"progress,omitempty"`
	Meta     map[string]any `json:"meta,omitempty"`
}

type GraphEdge struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Target string `json:"target"`
	Kind   string `json:"kind,omitempty"`
}

type GraphResponse struct {
	Mode         string             `json:"mode"`
	BatchID      string             `json:"batch_id,omitempty"`
	ProjectID    string             `json:"project_id,omitempty"`
	ProjectName  string             `json:"project_name,omitempty"`
	StandardID   string             `json:"standard_id,omitempty"`
	StandardName string             `json:"standard_name,omitempty"`
	Running      bool               `json:"running"`
	Progress     AssessmentProgress `json:"progress"`
	Nodes        []GraphNode        `json:"nodes"`
	Edges        []GraphEdge        `json:"edges"`
	ActiveNodeID string             `json:"active_node_id,omitempty"`
	GeneratedAt  time.Time          `json:"generated_at"`
}
