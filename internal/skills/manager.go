package skills

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/skill"

	"data-security-assessor/internal/util"
)

type SkillInfo struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	Instructions  string `json:"instructions"`
	Dir           string `json:"dir,omitempty"`
	Source        string `json:"source"` // builtin | user
	License       string `json:"license,omitempty"`
	Compatibility string `json:"compatibility,omitempty"`
}

type Manager struct {
	builtinDir string
	userDir    string

	mu  sync.RWMutex
	reg *skill.Registry
}

func New(builtinDir, userDir string) (*Manager, error) {
	_ = os.MkdirAll(userDir, 0o755)
	m := &Manager{builtinDir: builtinDir, userDir: userDir}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manager) Reload() error {
	reg := skill.NewRegistry()
	loadDir := func(dir string) error {
		if dir == "" {
			return nil
		}
		r, err := skill.LoadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		for _, s := range r.List() {
			reg.Add(s)
		}
		return nil
	}
	if err := loadDir(m.builtinDir); err != nil {
		return err
	}
	if err := loadDir(m.userDir); err != nil {
		return err
	}
	m.mu.Lock()
	m.reg = reg
	m.mu.Unlock()
	return nil
}

func (m *Manager) Registry() *skill.Registry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.reg
}

func (m *Manager) isBuiltin(dir string) bool {
	if m.builtinDir == "" || dir == "" {
		return false
	}
	b, _ := filepath.Abs(m.builtinDir)
	d, _ := filepath.Abs(dir)
	return d == b || strings.HasPrefix(d, b+string(os.PathSeparator))
}

func (m *Manager) List() []SkillInfo {
	reg := m.Registry()
	items := reg.List()
	out := make([]SkillInfo, 0, len(items))
	for _, s := range items {
		src := "user"
		if m.isBuiltin(s.Dir) {
			src = "builtin"
		}
		out = append(out, SkillInfo{
			Name:          s.Name,
			Description:   s.Description,
			Instructions:  s.Instructions,
			Dir:           s.Dir,
			Source:        src,
			License:       s.License,
			Compatibility: s.Compatibility,
		})
	}
	return out
}

func (m *Manager) Add(name, description, instructions string) (SkillInfo, error) {
	name = strings.TrimSpace(name)
	description = strings.TrimSpace(description)
	instructions = strings.TrimSpace(instructions)
	if name == "" {
		return SkillInfo{}, fmt.Errorf("技能名称不能为空")
	}
	if description == "" {
		description = util.TruncateRunes(name, 80)
	}
	if instructions == "" {
		return SkillInfo{}, fmt.Errorf("技能指令内容不能为空")
	}
	slug := util.Slug(name)
	dir := filepath.Join(m.userDir, slug)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return SkillInfo{}, err
	}
	content := fmt.Sprintf("---\nname: %s\ndescription: %s\n---\n\n%s\n", yamlScalar(name), yamlScalar(description), instructions)
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(content), 0o644); err != nil {
		return SkillInfo{}, err
	}
	if err := m.Reload(); err != nil {
		return SkillInfo{}, err
	}
	return SkillInfo{Name: name, Description: description, Instructions: instructions, Dir: dir, Source: "user"}, nil
}

func yamlScalar(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if strings.ContainsAny(s, ":#{}[],&*!|>'\"%@`") || strings.HasPrefix(s, "-") {
		return "\"" + strings.ReplaceAll(s, "\"", "\\\"") + "\""
	}
	return s
}

// Update edits an existing skill. Built-in skills are overridden in the user
// skill directory while the original built-in definition stays untouched.
func (m *Manager) Update(name, description, instructions string) (SkillInfo, error) {
	name = strings.TrimSpace(name)
	description = strings.TrimSpace(description)
	instructions = strings.TrimSpace(instructions)
	if name == "" {
		return SkillInfo{}, fmt.Errorf("技能名称不能为空")
	}
	if instructions == "" {
		return SkillInfo{}, fmt.Errorf("技能指令内容不能为空")
	}
	reg := m.Registry()
	existing, ok := reg.Get(name)
	if !ok {
		return SkillInfo{}, os.ErrNotExist
	}
	dir := filepath.Join(m.userDir, util.Slug(name))
	if !m.isBuiltin(existing.Dir) && existing.Dir != "" {
		userAbs, _ := filepath.Abs(m.userDir)
		if abs, err := filepath.Abs(existing.Dir); err == nil && (abs == userAbs || strings.HasPrefix(abs, userAbs+string(os.PathSeparator))) {
			dir = abs
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return SkillInfo{}, err
	}
	if description == "" {
		description = util.TruncateRunes(name, 80)
	}
	content := fmt.Sprintf("---\nname: %s\ndescription: %s\n---\n\n%s\n", yamlScalar(name), yamlScalar(description), instructions)
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(content), 0o644); err != nil {
		return SkillInfo{}, err
	}
	if err := m.Reload(); err != nil {
		return SkillInfo{}, err
	}
	return SkillInfo{Name: name, Description: description, Instructions: instructions, Dir: dir, Source: "user"}, nil
}

func (m *Manager) Delete(name string) error {
	reg := m.Registry()
	s, ok := reg.Get(name)
	if !ok {
		return os.ErrNotExist
	}
	if m.isBuiltin(s.Dir) {
		return fmt.Errorf("内置技能不可删除")
	}
	slug := util.Slug(name)
	// Prefer the actual directory recorded for the skill, validated to stay under userDir.
	userAbs, _ := filepath.Abs(m.userDir)
	target := filepath.Join(m.userDir, slug)
	if s.Dir != "" {
		if abs, err := filepath.Abs(s.Dir); err == nil && (abs == userAbs || strings.HasPrefix(abs, userAbs+string(os.PathSeparator))) {
			target = abs
		}
	}
	absTarget, _ := filepath.Abs(target)
	if absTarget != userAbs && !strings.HasPrefix(absTarget, userAbs+string(os.PathSeparator)) {
		return fmt.Errorf("非法技能路径")
	}
	if target == m.userDir || target == userAbs {
		return fmt.Errorf("非法技能路径")
	}
	if err := os.RemoveAll(target); err != nil {
		return err
	}
	return m.Reload()
}
