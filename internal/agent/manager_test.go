package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"data-security-assessor/internal/model"
	"data-security-assessor/internal/store"
)

type gatedProvider struct {
	gate   chan struct{}
	cancel bool
}

func (p *gatedProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "first"}, nil) {
			return
		}
		if p.gate != nil {
			select {
			case <-p.gate:
			case <-ctx.Done():
				yield(llm.StreamEvent{}, ctx.Err())
				return
			}
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: " second"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *gatedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "ok"}}}, "end_turn", llm.Usage{}, nil
}

func newTestManager(t *testing.T, prov llm.Provider) (*Manager, *store.Store, *model.SessionMeta) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	meta := &model.SessionMeta{ID: "sess-test", Title: "测试会话"}
	if err := st.SaveSession(meta); err != nil {
		t.Fatal(err)
	}
	sess := agentcore.NewSession(agentcore.Options{
		Provider:               prov,
		SystemPrompt:           []string{"test"},
		Tools:                  []tool.CoreTool{},
		PermissionMode:         permission.ModeDefault,
		MaxTokens:              64,
		SessionID:              meta.ID,
		DisableBackgroundTasks: true,
	})
	m := &Manager{store: st, active: map[string]*activeSession{
		meta.ID: {meta: *meta, sess: sess},
	}}
	return m, st, meta
}

func waitLive(t *testing.T, m *Manager, id string, atLeast int) []StreamEvent {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		evs, _ := m.LiveEvents(id)
		if len(evs) >= atLeast {
			return evs
		}
		if time.Now().After(deadline) {
			t.Fatalf("live events = %d, want at least %d", len(evs), atLeast)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestChatLiveEventsIgnoreClientCancelAndEmitFailure(t *testing.T) {
	gate := make(chan struct{})
	m, _, meta := newTestManager(t, &gatedProvider{gate: gate})
	reqCtx, cancelReq := context.WithCancel(context.Background())
	defer cancelReq()

	var emitMu sync.Mutex
	emitCalls := 0
	emit := func(ev StreamEvent) error {
		emitMu.Lock()
		emitCalls++
		emitMu.Unlock()
		return errors.New("client disconnected")
	}

	done := make(chan error, 1)
	go func() {
		done <- m.Chat(reqCtx, meta.ID, "hello", emit)
	}()

	// Wait until the first event is buffered while the provider is blocked,
	// then drop the original request context and release the provider.
	waitLive(t, m, meta.ID, 1)
	evs, busy := m.LiveEvents(meta.ID)
	if !busy || len(evs) == 0 || evs[0].Type != "text" || evs[0].Text != "first" {
		t.Fatalf("live state while running wrong: busy=%v events=%+v", busy, evs)
	}
	if !m.IsBusy(meta.ID) {
		t.Fatal("IsBusy should be true while running")
	}
	cancelReq()
	close(gate)

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Chat returned error despite emit/cancel failure: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Chat did not finish after client cancel")
	}

	evs, busy = m.LiveEvents(meta.ID)
	if busy || m.IsBusy(meta.ID) {
		t.Fatalf("run should be finished: live_busy=%v busy=%v", busy, m.IsBusy(meta.ID))
	}
	if len(evs) != 3 || evs[0].Text != "first" || evs[1].Text != " second" || evs[2].Type != "done" {
		t.Fatalf("buffered events wrong: %+v", evs)
	}
	emitMu.Lock()
	calls := emitCalls
	emitMu.Unlock()
	if calls != 1 {
		t.Fatalf("emit should detach after first failure, calls=%d", calls)
	}
	// Returned events are copies: mutating them must not affect the buffer.
	evs[0].Text = "mutated"
	again, _ := m.LiveEvents(meta.ID)
	if again[0].Text != "first" {
		t.Fatalf("LiveEvents did not return a copy: %+v", again[0])
	}
}

func TestChatStopCancelsRunAndBuffersErrorDone(t *testing.T) {
	gate := make(chan struct{})
	m, _, meta := newTestManager(t, &gatedProvider{gate: gate})
	done := make(chan error, 1)
	go func() {
		done <- m.Chat(context.Background(), meta.ID, "hello", nil)
	}()
	waitLive(t, m, meta.ID, 1)
	m.Stop(meta.ID)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Chat did not stop after Stop")
	}
	evs, busy := m.LiveEvents(meta.ID)
	if busy {
		t.Fatalf("live_busy should be false after stop: %+v", evs)
	}
	if len(evs) < 2 || evs[len(evs)-2].Type != "text" || evs[len(evs)-1].Type != "done" {
		t.Fatalf("stopped run should buffer final done event: %+v", evs)
	}
	if evs[len(evs)-1].Reason == "" {
		t.Fatalf("stopped done event should carry a terminal reason: %+v", evs[len(evs)-1])
	}
}

func TestChatBusyProtection(t *testing.T) {
	m := &Manager{active: map[string]*activeSession{
		"s-busy": {busy: true, live: &liveChat{events: []StreamEvent{{Type: "text", Text: "x", Input: json.RawMessage(`{"a":1}`)}}, running: true}},
	}}
	err := m.Chat(context.Background(), "s-busy", "hello", nil)
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy, got %v", err)
	}
	evs, busy := m.LiveEvents("s-busy")
	if !busy || len(evs) != 1 {
		t.Fatalf("LiveEvents wrong: busy=%v events=%+v", busy, evs)
	}
	if evs[0].Input == nil || string(evs[0].Input) != `{"a":1}` {
		t.Fatalf("input copy wrong: %+v", evs[0])
	}
}
