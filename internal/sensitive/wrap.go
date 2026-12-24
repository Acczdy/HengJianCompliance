package sensitive

import (
	"context"
	"encoding/json"
	"iter"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

func enabledNow(enabled func() bool) bool {
	if enabled == nil {
		return true
	}
	return enabled()
}

func policyNow(policy func() Policy) Policy {
	if policy == nil {
		return Policy{Enabled: true}
	}
	return policy()
}

// SanitizeBlockWithPolicy returns a sanitized copy of an llm.ContentBlock.
// Text, thinking and tool_result blocks (including nested content) are masked
// according to the policy.
func SanitizeBlockWithPolicy(b llm.ContentBlock, p Policy) (llm.ContentBlock, Stats) {
	var stats Stats
	if !p.Enabled {
		return b, stats
	}
	switch b.Type {
	case llm.BlockText:
		out, st := MaskTextWithPolicy(b.Text, p)
		b.Text = out
		stats.add(st)
	case llm.BlockThinking:
		out, st := MaskTextWithPolicy(b.Thinking, p)
		b.Thinking = out
		stats.add(st)
	case llm.BlockToolResult:
		out, st := MaskTextWithPolicy(b.Text, p)
		b.Text = out
		stats.add(st)
		if len(b.Content) > 0 {
			content := make([]llm.ContentBlock, len(b.Content))
			for i := range b.Content {
				cb, cst := SanitizeBlockWithPolicy(b.Content[i], p)
				content[i] = cb
				stats.add(cst)
			}
			b.Content = content
		}
	}
	return b, stats
}

// SanitizeMessageWithPolicy returns a sanitized copy of an llm.Message.
func SanitizeMessageWithPolicy(m llm.Message, p Policy) (llm.Message, Stats) {
	var stats Stats
	if len(m.Content) == 0 || !p.Enabled {
		return m, stats
	}
	out := m
	out.Content = make([]llm.ContentBlock, len(m.Content))
	for i := range m.Content {
		b, st := SanitizeBlockWithPolicy(m.Content[i], p)
		out.Content[i] = b
		stats.add(st)
	}
	return out, stats
}

// SanitizeMessagesWithPolicy returns sanitized copies of messages.
func SanitizeMessagesWithPolicy(msgs []llm.Message, p Policy) ([]llm.Message, Stats) {
	var stats Stats
	if len(msgs) == 0 || !p.Enabled {
		return msgs, stats
	}
	out := make([]llm.Message, len(msgs))
	for i := range msgs {
		m, st := SanitizeMessageWithPolicy(msgs[i], p)
		out[i] = m
		stats.add(st)
	}
	return out, stats
}

// SanitizeBlock returns a sanitized copy of an llm.ContentBlock using the
// default rule set.
func SanitizeBlock(b llm.ContentBlock) llm.ContentBlock {
	out, _ := SanitizeBlockWithPolicy(b, Policy{Enabled: true})
	return out
}

// SanitizeMessage returns a sanitized copy of an llm.Message using the default
// rule set.
func SanitizeMessage(m llm.Message) llm.Message {
	out, _ := SanitizeMessageWithPolicy(m, Policy{Enabled: true})
	return out
}

// SanitizeMessages returns sanitized copies of messages using the default rule
// set.
func SanitizeMessages(msgs []llm.Message) []llm.Message {
	out, _ := SanitizeMessagesWithPolicy(msgs, Policy{Enabled: true})
	return out
}

// SanitizeCompletionRequestWithPolicy returns a sanitized copy of req and the
// masking statistics. A disabled policy returns the original request unchanged.
func SanitizeCompletionRequestWithPolicy(req llm.CompletionRequest, p Policy) (llm.CompletionRequest, Stats) {
	var stats Stats
	if !p.Enabled {
		return req, stats
	}
	out := req
	if len(req.System) > 0 {
		sys := make([]string, len(req.System))
		for i, s := range req.System {
			masked, st := MaskTextWithPolicy(s, p)
			sys[i] = masked
			stats.add(st)
		}
		out.System = sys
	}
	msgs, mst := SanitizeMessagesWithPolicy(req.Messages, p)
	out.Messages = msgs
	stats.add(mst)
	return out, stats
}

// SanitizeCompletionRequest returns a sanitized copy of req using the default
// rule set. When enabled is false the original request is returned unchanged.
func SanitizeCompletionRequest(req llm.CompletionRequest, enabled bool) llm.CompletionRequest {
	if !enabled {
		return req
	}
	out, _ := SanitizeCompletionRequestWithPolicy(req, Policy{Enabled: true})
	return out
}

// SanitizeResultWithPolicy returns a sanitized copy of a tool result: text-
// bearing content blocks and Extra messages are masked according to the policy.
func SanitizeResultWithPolicy(res tool.Result, p Policy) (tool.Result, Stats) {
	var stats Stats
	if !p.Enabled {
		return res, stats
	}
	out := res
	if len(res.Content) > 0 {
		content := make([]llm.ContentBlock, len(res.Content))
		for i := range res.Content {
			b, st := SanitizeBlockWithPolicy(res.Content[i], p)
			content[i] = b
			stats.add(st)
		}
		out.Content = content
	}
	if len(res.Extra) > 0 {
		extra, est := SanitizeMessagesWithPolicy(res.Extra, p)
		out.Extra = extra
		stats.add(est)
	}
	return out, stats
}

// SanitizeResult returns a sanitized copy of a tool result using the default
// rule set.
func SanitizeResult(res tool.Result) tool.Result {
	out, _ := SanitizeResultWithPolicy(res, Policy{Enabled: true})
	return out
}

// WrapTool wraps a CoreTool so that its result content and Extra messages are
// masked using the default rule set whenever enabled() reports true. The switch
// is evaluated on every Call, so it can be toggled at runtime.
func WrapTool(inner tool.CoreTool, enabled func() bool) tool.CoreTool {
	return WrapToolWithPolicy(inner, func() Policy {
		if !enabledNow(enabled) {
			return Policy{Enabled: false}
		}
		return Policy{Enabled: true}
	}, nil)
}

// WrapToolWithPolicy wraps a CoreTool so that its result content and Extra
// messages are masked according to the policy returned by policy. onMask, when
// non-nil, is called with the masking statistics for every enabled call (even
// when nothing matched). The policy is re-evaluated on every Call.
func WrapToolWithPolicy(inner tool.CoreTool, policy func() Policy, onMask func(Stats)) tool.CoreTool {
	if inner == nil {
		return nil
	}
	return &wrappedTool{inner: inner, policy: policy, onMask: onMask}
}

type wrappedTool struct {
	inner  tool.CoreTool
	policy func() Policy
	onMask func(Stats)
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

func (w *wrappedTool) Call(ctx context.Context, input json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
	res, err := w.inner.Call(ctx, input, tc)
	p := policyNow(w.policy)
	if p.Enabled {
		var stats Stats
		res, stats = SanitizeResultWithPolicy(res, p)
		if w.onMask != nil {
			w.onMask(stats)
		}
	}
	return res, err
}

// AcceptsRawInput mirrors the optional interface the harness probes for, so
// wrapping does not change a tool's input-validation behavior.
func (w *wrappedTool) AcceptsRawInput() bool {
	if r, ok := w.inner.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

// WrapProvider wraps an llm.Provider so that every request (Complete and
// Stream) is sanitized using the default rule set before being delegated. The
// switch is evaluated on every call.
func WrapProvider(inner llm.Provider, enabled func() bool) llm.Provider {
	return WrapProviderWithPolicy(inner, func() Policy {
		if !enabledNow(enabled) {
			return Policy{Enabled: false}
		}
		return Policy{Enabled: true}
	}, nil)
}

// WrapProviderWithPolicy wraps an llm.Provider so that every request (Complete
// and Stream) is sanitized according to the policy returned by policy. onMask,
// when non-nil, is called with masking statistics for every enabled call.
// Streaming is preserved: Stream returns the inner provider's iterator
// unchanged.
func WrapProviderWithPolicy(inner llm.Provider, policy func() Policy, onMask func(Stats)) llm.Provider {
	if inner == nil {
		return nil
	}
	return &wrappedProvider{inner: inner, policy: policy, onMask: onMask}
}

type wrappedProvider struct {
	inner  llm.Provider
	policy func() Policy
	onMask func(Stats)
}

func (w *wrappedProvider) sanitize(req llm.CompletionRequest) llm.CompletionRequest {
	p := policyNow(w.policy)
	if !p.Enabled {
		return req
	}
	out, stats := SanitizeCompletionRequestWithPolicy(req, p)
	if w.onMask != nil {
		w.onMask(stats)
	}
	return out
}

func (w *wrappedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return w.inner.Complete(ctx, w.sanitize(req))
}

func (w *wrappedProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return w.inner.Stream(ctx, w.sanitize(req))
}
