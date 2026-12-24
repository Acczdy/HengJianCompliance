package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"data-security-assessor/internal/model"
)

type auditDigestPayload struct {
	ID         string              `json:"id"`
	Type       string              `json:"type"`
	Time       string              `json:"time"`
	ProjectID  string              `json:"project_id"`
	SessionID  string              `json:"session_id"`
	Name       string              `json:"name"`
	Source     string              `json:"source"`
	Status     string              `json:"status"`
	DurationMs int64               `json:"duration_ms"`
	Items      int                 `json:"items"`
	Rules      map[string]int      `json:"rules,omitempty"`
	Samples    map[string][]string `json:"samples,omitempty"`
}

func auditEventDigest(ev *model.AuditEvent, prevHash string) string {
	if ev == nil {
		return ""
	}
	p := auditDigestPayload{
		ID: ev.ID, Type: ev.Type, Time: ev.Time.UTC().Format(time.RFC3339Nano),
		ProjectID: ev.ProjectID, SessionID: ev.SessionID, Name: ev.Name,
		Source: ev.Source, Status: ev.Status, DurationMs: ev.DurationMs,
		Items: ev.Items, Rules: ev.Rules, Samples: ev.Samples,
	}
	b, _ := json.Marshal(p)
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write([]byte("\n"))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyAuditChain validates the SHA-256 hash chain of the persisted audit
// log. Legacy events written before hash chaining are skipped until the first
// hashed event; any unhashed event after the chain starts or any broken
// prev-hash/digest link is reported as invalid.
func (s *Store) VerifyAuditChain() (model.AuditIntegrity, error) {
	out := model.AuditIntegrity{Valid: true, VerifiedAt: time.Now()}
	events, err := s.ListAuditEvents()
	if err != nil {
		out.Valid = false
		out.Message = "读取审计记录失败: " + err.Error()
		return out, err
	}
	out.Total = len(events)
	started := false
	prev := ""
	for i := range events {
		ev := &events[i]
		if ev.Hash == "" {
			if started {
				out.Valid = false
				out.BrokenAt = ev.ID
				out.Message = fmt.Sprintf("第 %d 条审计事件缺少哈希链记录", i+1)
				return out, nil
			}
			out.Legacy++
			continue
		}
		if !started {
			started = true
			if auditEventDigest(ev, ev.PrevHash) != ev.Hash {
				out.Valid = false
				out.BrokenAt = ev.ID
				out.Message = fmt.Sprintf("第 %d 条审计事件哈希校验失败", i+1)
				return out, nil
			}
			prev = ev.Hash
			out.Hashed++
			continue
		}
		if ev.PrevHash != prev {
			out.Valid = false
			out.BrokenAt = ev.ID
			out.Message = fmt.Sprintf("第 %d 条审计事件前序哈希不匹配，记录可能被删除或篡改", i+1)
			return out, nil
		}
		if auditEventDigest(ev, prev) != ev.Hash {
			out.Valid = false
			out.BrokenAt = ev.ID
			out.Message = fmt.Sprintf("第 %d 条审计事件哈希校验失败", i+1)
			return out, nil
		}
		prev = ev.Hash
		out.Hashed++
	}
	if out.Hashed == 0 {
		out.Message = "暂无带哈希链的审计记录；产生新的事件后将自动开始校验"
	} else {
		out.Message = fmt.Sprintf("审计哈希链完整（已校验 %d 条，历史旧记录 %d 条）", out.Hashed, out.Legacy)
	}
	return out, nil
}
