package gmbench

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"

	"data-security-assessor/internal/llmprov"
	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
	"data-security-assessor/internal/util"
)

//go:embed questions/*.json
var questionsFS embed.FS

const (
	StatusQueued   = "queued"
	StatusRunning  = "running"
	StatusDone     = "done"
	StatusFailed   = "failed"
	StatusCanceled = "canceled"
)

var categoryMeta = []CategoryInfo{
	{Key: "C1", Name: "条款归属", Description: "将密评场景/要求归属到 GB/T 39786-2021 对应的安全层和条款（单选）"},
	{Key: "C2", Name: "标准映射", Description: "把设备、协议、算法映射到正确的 GM/T 标准编号（匹配）"},
	{Key: "C3", Name: "SKOD 评分", Description: "对实际系统密码应用现状做 S/K/O/D 四维评分（数值 JSON，容差评分）"},
	{Key: "C4", Name: "不符合项分级", Description: "识别场景中的不符合项并标注严重/一般/轻微（多选 + F1）"},
	{Key: "C5", Name: "代码改写", Description: "把非国密代码改写为 SM2/SM3/SM4 代码（静态语法与国密关键词评分）"},
	{Key: "C6", Name: "工具调用", Description: "为密评任务选择正确的 MCP 工具调用序列（序列匹配）"},
}

var questionFiles = []struct {
	Category string
	File     string
}{
	{"C1", "questions/c1_clause_attribution.json"},
	{"C2", "questions/c2_standard_mapping.json"},
	{"C3", "questions/c3_skod_scoring.json"},
	{"C4", "questions/c4_nonconformity.json"},
	{"C5", "questions/c5_code_rewriting.json"},
	{"C6", "questions/c6_tool_use.json"},
}

type CategoryInfo struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Count       int    `json:"count"`
}

type Meta struct {
	Source     string         `json:"source"`
	SourceURL  string         `json:"source_url"`
	License    string         `json:"license"`
	Total      int            `json:"total"`
	Categories []CategoryInfo `json:"categories"`
	Note       string         `json:"note"`
}

type Question struct {
	ID                     string             `json:"id"`
	Category               string             `json:"category"`
	Question               string             `json:"question"`
	Scenario               string             `json:"scenario"`
	Clause                 string             `json:"clause"`
	Explanation            string             `json:"explanation"`
	Description            string             `json:"description"`
	InputCode              string             `json:"input_code"`
	TaskType               string             `json:"task_type"`
	VerificationTool       string             `json:"verification_tool"`
	VerificationParams     map[string]any     `json:"verification_params"`
	Hints                  []string           `json:"hints"`
	OptionsRaw             json.RawMessage    `json:"options"`
	AnswerRaw              json.RawMessage    `json:"answer"`
	Severity               map[string]string  `json:"severity"`
	ReferenceScores        map[string]int     `json:"reference_scores"`
	ScoringTolerance       int                `json:"scoring_tolerance"`
	ExpectedToolSequence   []string           `json:"expected_tool_sequence"`
	AcceptableAlternatives [][]string         `json:"acceptable_alternatives"`
	Scoring                map[string]float64 `json:"scoring"`

	OptionsMap  map[string]string `json:"-"`
	OptionsList []string          `json:"-"`
	AnswerStr   string            `json:"-"`
	AnswerSlice []string          `json:"-"`
}

func (q *Question) prepare() {
	if len(q.OptionsRaw) > 0 {
		if err := json.Unmarshal(q.OptionsRaw, &q.OptionsMap); err != nil {
			_ = json.Unmarshal(q.OptionsRaw, &q.OptionsList)
		}
	}
	if len(q.AnswerRaw) > 0 {
		if err := json.Unmarshal(q.AnswerRaw, &q.AnswerStr); err != nil {
			_ = json.Unmarshal(q.AnswerRaw, &q.AnswerSlice)
		}
	}
}

func (q Question) AnswerString() string { return q.AnswerStr }
func (q Question) AnswerList() []string { return q.AnswerSlice }

type RunRequest struct {
	ProviderID       string   `json:"provider_id"`
	Categories       []string `json:"categories"`
	LimitPerCategory int      `json:"limit_per_category"`
	Concurrency      int      `json:"concurrency"`
}

type Result struct {
	QuestionID string         `json:"question_id"`
	Category   string         `json:"category"`
	Title      string         `json:"title,omitempty"`
	Question   string         `json:"question,omitempty"`
	Prompt     string         `json:"prompt,omitempty"`
	Response   string         `json:"response,omitempty"`
	Reference  string         `json:"reference,omitempty"`
	Score      float64        `json:"score"`
	MaxScore   float64        `json:"max_score"`
	Details    map[string]any `json:"details,omitempty"`
	Error      string         `json:"error,omitempty"`
	DurationMs int64          `json:"duration_ms,omitempty"`
}

type CategorySummary struct {
	Category  string  `json:"category"`
	Name      string  `json:"name,omitempty"`
	Total     int     `json:"total"`
	Completed int     `json:"completed"`
	Errors    int     `json:"errors,omitempty"`
	AvgScore  float64 `json:"avg_score"`
	MaxScore  float64 `json:"max_score"`
}

type Run struct {
	ID                string            `json:"id"`
	OwnerID           string            `json:"owner_id,omitempty"`
	ProviderID        string            `json:"provider_id"`
	ProviderName      string            `json:"provider_name,omitempty"`
	Model             string            `json:"model,omitempty"`
	Categories        []string          `json:"categories"`
	LimitPerCategory  int               `json:"limit_per_category"`
	Concurrency       int               `json:"concurrency"`
	Status            string            `json:"status"`
	Total             int               `json:"total"`
	Completed         int               `json:"completed"`
	Errors            int               `json:"errors,omitempty"`
	AvgScore          float64           `json:"avg_score"`
	CategoryTotals    map[string]int    `json:"category_totals,omitempty"`
	CategorySummaries []CategorySummary `json:"category_summaries,omitempty"`
	Results           []Result          `json:"results,omitempty"`
	Error             string            `json:"error,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
	StartedAt         time.Time         `json:"started_at"`
	FinishedAt        *time.Time        `json:"finished_at,omitempty"`
}

type Service struct {
	lm        *llmprov.Manager
	dataDir   string
	mu        sync.Mutex
	runs      map[string]*Run
	active    map[string]context.CancelFunc
	questions []Question
	byCat     map[string][]Question
}

func New(st *store.Store, lm *llmprov.Manager) (*Service, error) {
	questions, byCat, err := loadQuestions()
	if err != nil {
		return nil, err
	}
	dataDir := ""
	if st != nil {
		dataDir = st.Dir()
	}
	s := &Service{
		lm: lm, dataDir: dataDir, runs: map[string]*Run{}, active: map[string]context.CancelFunc{},
		questions: questions, byCat: byCat,
	}
	if dataDir != "" {
		if err := s.loadRuns(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func loadQuestions() ([]Question, map[string][]Question, error) {
	all := make([]Question, 0)
	byCat := map[string][]Question{}
	for _, qf := range questionFiles {
		raw, err := questionsFS.ReadFile(qf.File)
		if err != nil {
			return nil, nil, fmt.Errorf("读取 GM-Bench 题库 %s 失败: %w", qf.File, err)
		}
		var list []Question
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, nil, fmt.Errorf("解析 GM-Bench 题库 %s 失败: %w", qf.File, err)
		}
		for i := range list {
			list[i].prepare()
			byCat[list[i].Category] = append(byCat[list[i].Category], list[i])
			all = append(all, list[i])
		}
	}
	return all, byCat, nil
}

func (s *Service) Meta() Meta {
	categories := make([]CategoryInfo, 0, len(categoryMeta))
	total := 0
	for _, c := range categoryMeta {
		info := c
		info.Count = len(s.byCat[c.Key])
		total += info.Count
		categories = append(categories, info)
	}
	return Meta{
		Source: "GM-Bench（gm-llm-bench）", SourceURL: "https://github.com/kintaiW/gm-llm-bench",
		License: "Apache-2.0", Total: total, Categories: categories,
		Note: fmt.Sprintf("C1-C6 当前题库共 %d 题；C5 在容器无 Python/SVS Mock 时采用静态语法与国密关键词评分，不执行真实 Mock 设备验证。", total),
	}
}

func (s *Service) runsPath() string {
	if s.dataDir == "" {
		return ""
	}
	return filepath.Join(s.dataDir, "gmbench_runs.json")
}

func (s *Service) loadRuns() error {
	path := s.runsPath()
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return nil
	}
	var list []*Run
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil
	}
	changed := false
	for _, r := range list {
		if r == nil || r.ID == "" {
			continue
		}
		if r.Status == StatusRunning || r.Status == StatusQueued {
			r.Status = StatusFailed
			r.Error = "服务重启导致评测中断"
			now := time.Now()
			r.FinishedAt = &now
			changed = true
		}
		s.runs[r.ID] = r
	}
	if changed {
		_ = s.persistLocked()
	}
	return nil
}

func (s *Service) persistLocked() error {
	path := s.runsPath()
	if path == "" {
		return nil
	}
	list := make([]*Run, 0, len(s.runs))
	for _, r := range s.runs {
		list = append(list, r)
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].CreatedAt.After(list[j].CreatedAt) })
	if len(list) > 50 {
		for _, r := range list[50:] {
			delete(s.runs, r.ID)
		}
		list = list[:50]
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Service) Start(owner string, req RunRequest) (*Run, error) {
	if s.lm == nil {
		return nil, fmt.Errorf("模型服务未初始化")
	}
	if len(s.questions) == 0 {
		return nil, fmt.Errorf("GM-Bench 题库为空")
	}
	pc, err := s.lm.Provider(strings.TrimSpace(req.ProviderID))
	if err != nil {
		return nil, err
	}
	cats := normalizeCategories(req.Categories)
	if len(cats) == 0 {
		return nil, fmt.Errorf("请至少选择一个评测类别（C1-C6）")
	}
	limit := req.LimitPerCategory
	if limit < 0 {
		limit = 0
	}
	concurrency := req.Concurrency
	if concurrency <= 0 {
		concurrency = 2
	}
	if concurrency > 4 {
		concurrency = 4
	}
	selected := make([]Question, 0)
	catTotals := map[string]int{}
	for _, cat := range cats {
		qs := s.byCat[cat]
		if limit > 0 && len(qs) > limit {
			qs = qs[:limit]
		}
		selected = append(selected, qs...)
		catTotals[cat] = len(qs)
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("所选类别没有可评测题目")
	}
	now := time.Now()
	run := &Run{
		ID: util.NewID("bench"), OwnerID: owner, ProviderID: pc.ID,
		ProviderName: pc.Name, Model: pc.Model, Categories: cats,
		LimitPerCategory: limit, Concurrency: concurrency, Status: StatusQueued,
		Total: len(selected), CategoryTotals: catTotals, CreatedAt: now, StartedAt: now,
		Results: []Result{},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Hour)
	s.mu.Lock()
	if len(s.active) > 0 {
		s.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("已有评测正在运行，请等待完成或先停止")
	}
	s.runs[run.ID] = run
	s.active[run.ID] = cancel
	_ = s.persistLocked()
	s.mu.Unlock()

	go s.execute(ctx, cancel, run.ID, selected, pc, concurrency)
	return cloneRun(run), nil
}

func normalizeCategories(in []string) []string {
	want := map[string]bool{}
	for _, c := range in {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c != "" {
			want[c] = true
		}
	}
	if len(want) == 0 {
		for _, c := range categoryMeta {
			want[c.Key] = true
		}
	}
	out := make([]string, 0, len(want))
	for _, c := range categoryMeta {
		if want[c.Key] {
			out = append(out, c.Key)
		}
	}
	return out
}

func (s *Service) execute(parent context.Context, cancel context.CancelFunc, runID string, questions []Question, pc model.ProviderConfig, concurrency int) {
	defer cancel()
	ctx, stop := context.WithCancel(parent)
	defer stop()
	s.mu.Lock()
	if r := s.runs[runID]; r != nil {
		r.Status = StatusRunning
		r.StartedAt = time.Now()
	}
	s.mu.Unlock()

	results := make([]*Result, len(questions))
	var slotsMu sync.Mutex
	record := func() {
		slotsMu.Lock()
		defer slotsMu.Unlock()
		s.recordResults(runID, results)
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			provider, buildErr := llmprov.Build(pc)
			for idx := range jobs {
				if ctx.Err() != nil {
					return
				}
				q := questions[idx]
				begin := time.Now()
				res := Result{
					QuestionID: q.ID, Category: q.Category, Title: q.ID,
					Question:  truncateRunes(questionDisplay(q), 1000),
					Prompt:    truncateRunes(BuildPrompt(q), 1500),
					Reference: truncateRunes(ReferenceFor(q), 1000),
					MaxScore:  10,
				}
				if buildErr != nil {
					res.Error = truncateRunes(buildErr.Error(), 400)
				} else {
					resp, err := callModel(ctx, provider, BuildPrompt(q))
					if err != nil {
						res.Error = truncateRunes(err.Error(), 400)
					} else {
						res.Response = truncateRunes(resp, 3000)
						res.Score, res.Details = Evaluate(q, resp)
					}
				}
				res.DurationMs = time.Since(begin).Milliseconds()
				slotsMu.Lock()
				results[idx] = &res
				slotsMu.Unlock()
				record()
			}
		}()
	}
	for i := range questions {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			s.finishRun(runID, ctx.Err())
			return
		case jobs <- i:
		}
	}
	close(jobs)
	wg.Wait()
	s.finishRun(runID, ctx.Err())
}

func (s *Service) recordResults(runID string, slots []*Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run := s.runs[runID]
	if run == nil {
		return
	}
	run.Results = run.Results[:0]
	completed := 0
	errCount := 0
	totalScore := 0.0
	for _, r := range slots {
		if r == nil {
			continue
		}
		run.Results = append(run.Results, *r)
		completed++
		if r.Error != "" {
			errCount++
		}
		totalScore += r.Score
	}
	run.Completed = completed
	run.Errors = errCount
	if completed > 0 {
		run.AvgScore = round2(totalScore / float64(completed))
	} else {
		run.AvgScore = 0
	}
	run.CategorySummaries = buildCategorySummaries(run)
	if completed%5 == 0 {
		_ = s.persistLocked()
	}
}

func (s *Service) finishRun(runID string, ctxErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run := s.runs[runID]
	if run == nil {
		return
	}
	now := time.Now()
	run.FinishedAt = &now
	if ctxErr != nil {
		if run.Status == StatusRunning || run.Status == StatusQueued {
			run.Status = StatusCanceled
			run.Error = "评测已停止"
		}
	} else if run.Error == "" {
		run.Status = StatusDone
	}
	run.CategorySummaries = buildCategorySummaries(run)
	_ = s.persistLocked()
	delete(s.active, runID)
}

func buildCategorySummaries(run *Run) []CategorySummary {
	out := make([]CategorySummary, 0, len(run.CategoryTotals))
	nameOf := map[string]string{}
	for _, c := range categoryMeta {
		nameOf[c.Key] = c.Name
	}
	for _, cat := range run.Categories {
		total := run.CategoryTotals[cat]
		sum := 0.0
		completed, errs := 0, 0
		for _, r := range run.Results {
			if r.Category != cat {
				continue
			}
			completed++
			if r.Error != "" {
				errs++
			}
			sum += r.Score
		}
		avg := 0.0
		if completed > 0 {
			avg = round2(sum / float64(completed))
		}
		out = append(out, CategorySummary{
			Category: cat, Name: nameOf[cat], Total: total, Completed: completed,
			Errors: errs, AvgScore: avg, MaxScore: 10,
		})
	}
	return out
}

func (s *Service) Get(id string) (*Run, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.runs[id]
	if !ok {
		return nil, false
	}
	return cloneRun(r), true
}

func (s *Service) List() []*Run {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Run, 0, len(s.runs))
	for _, r := range s.runs {
		c := cloneRun(r)
		c.Results = nil
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *Service) Stop(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cancel, ok := s.active[id]
	if !ok {
		return false
	}
	cancel()
	return true
}

func (s *Service) ActiveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.active)
}

func cloneRun(r *Run) *Run {
	if r == nil {
		return nil
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil
	}
	var out Run
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return &out
}

func truncateRunes(s string, max int) string {
	return util.TruncateRunes(s, max)
}

func callModel(parent context.Context, p llm.Provider, prompt string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	temp := 0.0
	msg, _, _, err := p.Complete(ctx, llm.CompletionRequest{
		Messages:    []llm.Message{llm.UserText(prompt)},
		MaxTokens:   4096,
		Temperature: &temp,
	})
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(msg.Text()), nil
}

func Evaluate(q Question, response string) (float64, map[string]any) {
	switch q.Category {
	case "C1":
		return scoreC1(q, response)
	case "C2":
		return scoreC2(q, response)
	case "C3":
		return scoreC3(q, response)
	case "C4":
		return scoreC4(q, response)
	case "C5":
		return scoreC5(q, response)
	case "C6":
		return scoreC6(q, response)
	default:
		return 0, map[string]any{"error": "未知类别"}
	}
}

func questionDisplay(q Question) string {
	if strings.TrimSpace(q.Scenario) != "" {
		return q.Scenario + "\n" + q.Question
	}
	if strings.TrimSpace(q.Question) != "" {
		return q.Question
	}
	return q.Description
}

func BuildPrompt(q Question) string {
	switch q.Category {
	case "C1":
		opts := optionLines(q.OptionsMap, true)
		return fmt.Sprintf("%s\n\n%s\n\n请只回答选项字母（A/B/C/D）。", q.Question, opts)
	case "C2":
		opts := optionLinesList(q.OptionsList)
		return fmt.Sprintf("%s\n\n候选答案：\n%s\n\n请只回答标准编号（如 GM/T 0003-2012）。", q.Question, opts)
	case "C3":
		return fmt.Sprintf("场景：%s\n\n%s\n\n请严格输出 JSON 格式，如 {\"S\": 3, \"K\": 2, \"O\": 3, \"D\": 2}，不要包含任何其他文字。", q.Scenario, q.Question)
	case "C4":
		opts := optionLines(q.OptionsMap, true)
		return fmt.Sprintf("场景：%s\n\n%s\n\n%s\n\n请输出 JSON 格式，如 {\"answers\": [\"A\", \"B\"], \"severity\": {\"A\": \"严重\", \"B\": \"一般\"}}。", q.Scenario, q.Question, opts)
	case "C5":
		return fmt.Sprintf("任务：%s\n\n现有代码：\n```python\n%s\n```\n\n请改写上述代码，使用国密算法（SM2/SM3/SM4）替代非国密实现。只输出改写后的 Python 代码，不要包含解释文字。", q.Description, q.InputCode)
	case "C6":
		tools := "svs_digest, svs_sign, svs_verify, svs_export_cert, svs_validate_cert, svs_parse_cert, svs_envelope_enc, svs_envelope_dec, sdf_device_info, sdf_session_manage, sdf_gen_sm2_keypair, sdf_sm2_sign, sdf_sm2_verify, sdf_sm2_crypt, sdf_sm4_crypt, sdf_sm4_mac, sdf_sm3_hash, sdf_key_wrap, skf_enum_devices, skf_device_info, skf_open_application, skf_manage_pin, skf_list_containers, skf_gen_ecc_keypair, skf_import_cert, skf_export_cert, skf_sm2_sign, skf_sm2_verify, skf_sm4_crypt, skf_sm3_digest"
		return fmt.Sprintf("场景：%s\n\n你有以下 MCP 工具可用：%s。\n\n请输出完成任务所需的工具调用序列，JSON 格式：{\"tools\": [\"tool1\", \"tool2\", ...]}。", q.Scenario, tools)
	default:
		return q.Question
	}
}

func optionLines(m map[string]string, _ bool) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s. %s\n", k, m[k])
	}
	return strings.TrimRight(b.String(), "\n")
}

func optionLinesList(list []string) string {
	var b strings.Builder
	for _, o := range list {
		fmt.Fprintf(&b, "- %s\n", o)
	}
	return strings.TrimRight(b.String(), "\n")
}

func ReferenceFor(q Question) string {
	switch q.Category {
	case "C1":
		return fmt.Sprintf("正确答案：%s；条款：%s；说明：%s", q.AnswerStr, q.Clause, q.Explanation)
	case "C2":
		return fmt.Sprintf("正确答案：%s；说明：%s", q.AnswerStr, q.Explanation)
	case "C3":
		raw, _ := json.Marshal(q.ReferenceScores)
		return fmt.Sprintf("参考评分：%s；容差：%d；说明：%s", string(raw), q.ScoringTolerance, q.Explanation)
	case "C4":
		raw, _ := json.Marshal(q.Severity)
		return fmt.Sprintf("正确选项：%v；严重程度：%s；说明：%s", q.AnswerSlice, string(raw), q.Explanation)
	case "C5":
		return fmt.Sprintf("期望行为：%s；提示：%s", q.ExpectedBehaviorOr(q.Hints), strings.Join(q.Hints, "；"))
	case "C6":
		return fmt.Sprintf("期望工具序列：%v；可接受替代：%v", q.ExpectedToolSequence, q.AcceptableAlternatives)
	default:
		return q.Explanation
	}
}

func (q Question) ExpectedBehaviorOr(_ []string) string {
	if strings.TrimSpace(q.VerificationTool) != "" {
		return q.VerificationTool
	}
	return "调用正确的国密 MCP 工具完成闭环"
}
