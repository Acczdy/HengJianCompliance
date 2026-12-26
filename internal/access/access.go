// Package access carries the authenticated caller context into built-in MCP
// tool executions and enforces project visibility rules on the server side.
package access

import (
	"bytes"
	"encoding/json"
	"strings"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

// Field is the reserved argument key injected by the agent tool guard. Model
// supplied values are overwritten before a built-in MCP tool is invoked.
const Field = "_caller"

type Caller struct {
	Username string `json:"username"`
	Admin    bool   `json:"admin,omitempty"`
}

func Extract(raw json.RawMessage) Caller {
	if len(bytes.TrimSpace(raw)) == 0 {
		return Caller{}
	}
	var wrapper struct {
		Caller Caller `json:"_caller"`
	}
	_ = json.Unmarshal(raw, &wrapper)
	return wrapper.Caller
}

func Inject(raw json.RawMessage, caller Caller) (json.RawMessage, error) {
	args := map[string]any{}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && string(trimmed) != "null" {
		if err := json.Unmarshal(trimmed, &args); err != nil {
			return nil, err
		}
		if args == nil {
			args = map[string]any{}
		}
	}
	args[Field] = caller
	return json.Marshal(args)
}

// Full reports whether the caller may see all projects and assets. An empty
// username preserves the existing single-user/embedded mode.
func (c Caller) Full() bool {
	return c.Admin || strings.TrimSpace(c.Username) == ""
}

func CanAccessProject(st *store.Store, c Caller, projectID string) bool {
	if c.Full() {
		return true
	}
	if st == nil {
		return false
	}
	pid := strings.TrimSpace(projectID)
	if pid == "" {
		return false
	}
	p, err := st.GetProject(pid)
	if err != nil || p == nil {
		return false
	}
	if p.OwnerID != "" && p.OwnerID == c.Username {
		return true
	}
	for _, u := range p.SharedWith {
		if u == c.Username {
			return true
		}
	}
	return false
}

func CanAccessAsset(st *store.Store, c Caller, a *model.Asset) bool {
	if a == nil {
		return false
	}
	if c.Full() {
		return true
	}
	return CanAccessProject(st, c, a.ProjectID)
}
