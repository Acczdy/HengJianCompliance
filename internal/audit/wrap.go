package audit

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

// WrapTool wraps a CoreTool so each call is timed and recorded as a tool_call
// audit event under projectID/sessionID. The wrapper preserves the full tool
// interface, including the optional AcceptsRawInput capability.
func WrapTool(inner tool.CoreTool, svc *Service, projectID, sessionID string) tool.CoreTool {
	if inner == nil {
		return nil
	}
	return &wrappedTool{inner: inner, svc: svc, projectID: projectID, sessionID: sessionID}
}

type wrappedTool struct {
	inner     tool.CoreTool
	svc       *Service
	projectID string
	sessionID string
}

func (w *wrappedTool) Name() string                { return w.inner.Name() }
func (w *wrappedTool) Description() string         { return w.inner.Description() }
func (w *wrappedTool) Prompt() string              { return w.inner.Prompt() }
func (w *wrappedTool) InputSchema() map[string]any { return w.inner.InputSchema() }

func (w *wrappedTool) IsReadOnly(input json.RawMessage) bool {
	return w.inner.IsReadOnly(input)
}

func (w *wrappedTool) IsConcurrencySafe(input json.RawMessage) bool {
	return w.inner.IsConcurrencySafe(input)
}

func (w *wrappedTool) CheckPermissions(ctx context.Context, input json.RawMessage, pc permission.Context) permission.Decision {
	return w.inner.CheckPermissions(ctx, input, pc)
}

// AcceptsRawInput mirrors the optional interface probed by the harness.
func (w *wrappedTool) AcceptsRawInput() bool {
	if r, ok := w.inner.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (w *wrappedTool) Call(ctx context.Context, input json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	start := time.Now()
	res, err := w.inner.Call(ctx, input, tc)
	dur := time.Since(start)
	isErr := err != nil || res.IsError
	w.svc.RecordTool(w.inner.Name(), w.projectID, w.sessionID, dur, isErr)
	return res, err
}
