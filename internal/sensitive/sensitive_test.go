package sensitive

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

func TestMaskTextSecrets(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "shell assignment",
			in:   "export DB_PASSWORD=SuperSecret123",
			want: "export DB_PASSWORD=" + MaskToken,
		},
		{
			name: "colon value masks rest of line",
			in:   "password: my secret value",
			want: "password: " + MaskToken,
		},
		{
			name: "json quoted",
			in:   `{"user":"alice","password":"p@ss","token": "abc","note":"hi"}`,
			want: `{"user":"alice","password":"` + MaskToken + `","token": "` + MaskToken + `","note":"hi"}`,
		},
		{
			name: "cli equals",
			in:   "mysql --api-key=abc123 -h 10.0.0.5",
			want: "mysql --api-key=" + MaskToken + " -h " + IPAlias("10.0.0.5"),
		},
		{
			name: "cli space",
			in:   "tool --token secretvalue --verbose",
			want: "tool --token " + MaskToken + " --verbose",
		},
		{
			name: "authorization header",
			in:   "Authorization: Bearer abcdef123456",
			want: "Authorization: " + MaskToken,
		},
		{
			name: "bearer bare",
			in:   "use Bearer abcdef123456 to call",
			want: "use Bearer " + MaskToken + " to call",
		},
		{
			name: "cookie header",
			in:   "Cookie: session_id=abc; theme=dark",
			want: "Cookie: " + MaskToken,
		},
		{
			name: "jwt",
			in:   "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
			want: "jwt=" + MaskToken,
		},
		{
			name: "url credentials",
			in:   "https://admin:s3cr3t@db.example.com:5432/app",
			want: "https://admin:" + MaskToken + "@db.example.com:5432/app",
		},
		{
			name: "json secret_key",
			in:   `{"secret_key": "xyz"}`,
			want: `{"secret_key": "` + MaskToken + `"}`,
		},
		{
			name: "quoted value",
			in:   `password="my pass"`,
			want: `password="` + MaskToken + `"`,
		},
		{
			name: "session id",
			in:   "session_id=9f8e7d6c",
			want: "session_id=" + MaskToken,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := MaskText(tc.in)
			if got != tc.want {
				t.Fatalf("MaskText(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if again := MaskText(got); again != got {
				t.Fatalf("not idempotent: %q -> %q", got, again)
			}
		})
	}
}

func TestMaskTextPII(t *testing.T) {
	in := "身份证 110101199003071234，手机 13800138000，银行卡 6222021234567890123。"
	got := MaskText(in)
	if !strings.Contains(got, "110*************34") {
		t.Errorf("id card not masked: %q", got)
	}
	if !strings.Contains(got, "138****8000") {
		t.Errorf("mobile not masked: %q", got)
	}
	if !strings.Contains(got, "6222***********0123") {
		t.Errorf("bank card not masked: %q", got)
	}
	if again := MaskText(got); again != got {
		t.Errorf("PII not idempotent: %q -> %q", got, again)
	}
}

func TestMaskTextPEMBlock(t *testing.T) {
	in := "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabc123\n-----END RSA PRIVATE KEY-----\nafter password=xyz"
	got := MaskText(in)
	if strings.Contains(got, "MIIEowIBAAKCAQEA") || strings.Contains(got, "abc123") || strings.Contains(got, "xyz") {
		t.Fatalf("secret leaked: %q", got)
	}
	if !strings.Contains(got, "before") || !strings.Contains(got, "after") {
		t.Fatalf("surrounding text lost: %q", got)
	}
	if !strings.Contains(got, MaskToken) {
		t.Fatalf("missing mask token: %q", got)
	}
	if again := MaskText(got); again != got {
		t.Fatalf("PEM not idempotent:\nfirst:  %q\nsecond: %q", got, again)
	}

	unclosed := "x\n-----BEGIN PRIVATE KEY-----\nabcdef"
	if got := MaskText(unclosed); strings.Contains(got, "abcdef") {
		t.Fatalf("unclosed PEM leaked: %q", got)
	}
}

func TestMaskTextLeavesSafeContent(t *testing.T) {
	safe := []string{
		"password policy requires a minimum length of 12 characters",
		"the token bucket algorithm limits bursts",
		"private key management process",
		"secret management is important",
		"version 1.2.3 released",
	}
	for _, s := range safe {
		if got := MaskText(s); got != s {
			t.Errorf("safe text modified: %q -> %q", s, got)
		}
	}
}

func TestMaskTextIPAddressDefault(t *testing.T) {
	in := "server 192.168.1.10 and 10.0.0.1:22 are reachable"
	got := MaskText(in)
	want := "server " + IPAlias("192.168.1.10") + " and " + IPAlias("10.0.0.1") + ":22 are reachable"
	if got != want {
		t.Fatalf("MaskText(%q) = %q, want %q", in, got, want)
	}
	if strings.Contains(got, "192.168.1.10") || strings.Contains(got, "10.0.0.1") {
		t.Fatalf("IP leaked: %q", got)
	}
	if again := MaskText(got); again != got {
		t.Fatalf("IP masking not idempotent: %q -> %q", got, again)
	}
	alias := IPAlias("10.0.0.1")
	if !strings.HasPrefix(alias, "[IP-") || !strings.HasSuffix(alias, "]") || len(alias) != len("[IP-")+8+1 {
		t.Fatalf("unexpected IP alias format: %q", alias)
	}
	if alias != IPAlias("10.0.0.1") {
		t.Fatal("IP alias must be stable")
	}
	if IPAlias("10.0.0.1") == IPAlias("10.0.0.2") {
		t.Fatal("distinct IPs must produce distinct aliases")
	}
	// Selecting rules that exclude ip_address leaves IP addresses untouched.
	if got, _ := MaskTextWithRuleIDs(in, []string{RuleMobile}); got != in {
		t.Fatalf("ip_address masked without selecting rule: %q", got)
	}
}

func TestMaskTextPreservesNewlines(t *testing.T) {
	in := "line1 password=abc\nline2 user=alice\nline3 token: xyz\nline4\n"
	got := MaskText(in)
	if strings.Count(got, "\n") != strings.Count(in, "\n") {
		t.Fatalf("newline count changed: %q", got)
	}
}

func TestMaskTextWithStats(t *testing.T) {
	in := "password=abc\ntoken: xyz\nAuthorization: Bearer abcdefgh1234\nBearer abcdefgh1234\n" +
		"id 110101199003071234 phone 13800138000 card 6222021234567890123\n" +
		"redis://user:pass@127.0.0.1:6379\n"
	out, stats := MaskTextWithStats(in)
	if stats.KeyValues < 3 || stats.BearerTokens != 1 || stats.IDCards != 1 || stats.Mobiles != 1 || stats.BankCards != 1 || stats.URLCreds != 1 {
		t.Fatalf("unexpected stats: %+v\nout=%q", stats, out)
	}
	if len(stats.Samples) == 0 {
		t.Fatalf("expected samples, got none: %+v", stats)
	}
}

func TestMaskTextSamples(t *testing.T) {
	in := strings.Join([]string{
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEA",
		"-----END RSA PRIVATE KEY-----",
		"export DB_PASSWORD=SuperSecret123",
		`{"api_key":"k-1234567890"}`,
		"https://admin:s3cr3t@db.example.com:5432/app",
		"Authorization: Bearer abcdefgh1234",
		"call Bearer abcdefgh1234 now",
		"jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"id 110101199003071234 phone 13800138000 card 6222021234567890123",
		"server 10.0.0.5",
	}, "\n")
	_, stats := MaskTextWithStats(in)

	wantContains := map[string]string{
		RulePrivateKey:     "-----BEGIN RSA PRIVATE KEY----- *** → " + MaskToken,
		RuleCredentials:    "DB_PASSWORD=*** → DB_PASSWORD=" + MaskToken,
		RuleURLCredentials: "https://admin:***@ → https://admin:" + MaskToken + "@",
		RuleBearerJWT:      "Bearer *** → Bearer " + MaskToken,
		RuleIDCard:         "110101199003071234 → 110*************34",
		RuleMobile:         "13800138000 → 138****8000",
		RuleBankCard:       "6222021234567890123 → 6222***********0123",
		RuleIPAddress:      "10.0.0.5 → " + IPAlias("10.0.0.5"),
	}
	for rule, want := range wantContains {
		found := false
		for _, sample := range stats.Samples[rule] {
			if sample == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("rule %s samples = %v, want to contain %q", rule, stats.Samples[rule], want)
		}
	}
	// Raw credential/private-key values must never appear in samples.
	var all []string
	for _, list := range stats.Samples {
		all = append(all, list...)
	}
	joined := strings.Join(all, "\n")
	for _, raw := range []string{"SuperSecret123", "k-1234567890", "s3cr3t", "abcdefgh1234", "eyJhbGci", "MIIEowIBAAKCAQEA"} {
		if strings.Contains(joined, raw) {
			t.Errorf("sample leaked raw secret %q: %s", raw, joined)
		}
	}
	// Non-secret IP/PII samples may include the original value.
	if !strings.Contains(joined, "13800138000") || !strings.Contains(joined, "10.0.0.5") {
		t.Errorf("expected IP/PII before values in samples: %s", joined)
	}
}

func TestStatsSamplesCapDedupeAndNoAliasing(t *testing.T) {
	_, stats := MaskTextWithStats("password=p1 token=p2 api_key=p3 secret=p4")
	if got := len(stats.Samples[RuleCredentials]); got != MaxSamplesPerRule {
		t.Fatalf("credentials samples len = %d, want %d: %v", got, MaxSamplesPerRule, stats.Samples[RuleCredentials])
	}
	stats.AddSample(RuleCredentials, stats.Samples[RuleCredentials][0])
	if got := len(stats.Samples[RuleCredentials]); got != MaxSamplesPerRule {
		t.Fatalf("duplicate sample grew list: %d", got)
	}

	src := Stats{Samples: map[string][]string{RuleMobile: {"13800138000 → 138****8000"}}}
	var dst Stats
	dst.Merge(src)
	dst.AddSample(RuleMobile, "13900139000 → 139****9000")
	if len(src.Samples[RuleMobile]) != 1 {
		t.Fatalf("Merge aliased source slice: %v", src.Samples[RuleMobile])
	}
	src.Samples[RuleMobile][0] = "mutated"
	if dst.Samples[RuleMobile][0] == "mutated" {
		t.Fatalf("dst aliased source samples after merge: %v", dst.Samples[RuleMobile])
	}

	clone := src.Clone()
	clone.Samples[RuleMobile][0] = "clone-mutated"
	if src.Samples[RuleMobile][0] == "clone-mutated" {
		t.Fatalf("Clone aliased source samples: %v", src.Samples)
	}
	clone.Samples[RuleIPAddress] = []string{"x → y"}
	if _, ok := src.Samples[RuleIPAddress]; ok {
		t.Fatalf("Clone aliased source map: %v", src.Samples)
	}
}

func TestMaskTextIdempotentComposite(t *testing.T) {
	in := strings.Join([]string{
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"b3BlbnNzaC1rZXktdjEAAAAA",
		"-----END OPENSSH PRIVATE KEY-----",
		`{"api_key":"k-1234567890","cookie":"sid=abc"}`,
		"export SSH_PASSPHRASE=topsecret",
		"postgres://root:toor@10.0.0.2:5432/db",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"联系方式 13800138000，证件 110101199003071234",
	}, "\n")
	once := MaskText(in)
	twice := MaskText(once)
	if once != twice {
		t.Fatalf("MaskText not idempotent:\nonce:  %q\ntwice: %q", once, twice)
	}
	for _, leaked := range []string{"b3BlbnNzaC1rZXktdjEAAAAA", "k-1234567890", "topsecret", "toor", "eyJhbGci", "13800138000", "110101199003071234"} {
		if strings.Contains(once, leaked) {
			t.Errorf("leaked %q in %q", leaked, once)
		}
	}
}

func TestSanitizeCompletionRequest(t *testing.T) {
	req := llm.CompletionRequest{
		System: []string{"sys password=syssecret"},
		Messages: []llm.Message{
			llm.UserText("my password=usersecret"),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
				llm.ToolResultText("tu-1", "db password=resultsecret", false),
			}},
		},
	}
	out := SanitizeCompletionRequest(req, true)
	if strings.Contains(out.System[0], "syssecret") {
		t.Errorf("system not sanitized: %q", out.System[0])
	}
	if strings.Contains(out.Messages[0].Text(), "usersecret") {
		t.Errorf("user text not sanitized: %q", out.Messages[0].Text())
	}
	if got := out.Messages[1].Content[0].Content[0].Text; strings.Contains(got, "resultsecret") {
		t.Errorf("tool result not sanitized: %q", got)
	}
	// original request must be untouched
	if !strings.Contains(req.Messages[0].Text(), "usersecret") {
		t.Errorf("original request mutated")
	}
	if same := SanitizeCompletionRequest(req, false); same.System[0] != req.System[0] || same.Messages[0].Text() != req.Messages[0].Text() {
		t.Errorf("disabled sanitize changed request")
	}
}

type mockProvider struct {
	lastCompleteReq llm.CompletionRequest
	lastStreamReq   llm.CompletionRequest
	streamCalls     int
}

func (m *mockProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	m.lastCompleteReq = req
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}, "end_turn", llm.Usage{}, nil
}

func (m *mockProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	m.lastStreamReq = req
	m.streamCalls++
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "streamed"}, nil)
	}
}

func TestWrapProviderDynamicAndStream(t *testing.T) {
	inner := &mockProvider{}
	enabled := true
	p := WrapProvider(inner, func() bool { return enabled })

	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("password=secret1")}}); err != nil {
		t.Fatal(err)
	}
	if got := inner.lastCompleteReq.Messages[0].Text(); got != "password="+MaskToken {
		t.Fatalf("Complete not sanitized: %q", got)
	}

	enabled = false
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("password=secret2")}}); err != nil {
		t.Fatal(err)
	}
	if got := inner.lastCompleteReq.Messages[0].Text(); got != "password=secret2" {
		t.Fatalf("disabled wrapper changed content: %q", got)
	}

	enabled = true
	var events []llm.StreamEvent
	for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("token=secret3")}}) {
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, ev)
	}
	if inner.streamCalls != 1 || len(events) != 1 || events[0].Text != "streamed" {
		t.Fatalf("stream not preserved: calls=%d events=%#v", inner.streamCalls, events)
	}
	if strings.Contains(inner.lastStreamReq.Messages[0].Text(), "secret3") {
		t.Fatalf("Stream not sanitized: %q", inner.lastStreamReq.Messages[0].Text())
	}
}

func TestWrapTool(t *testing.T) {
	inner := tool.Build(tool.Spec{
		Name:        "demo_tool",
		Description: "demo",
		Schema:      map[string]any{"type": "object"},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Run: func(ctx context.Context, in json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			return tool.Result{
				Content: []llm.ContentBlock{llm.TextBlock("password=resultsecret")},
				Extra:   []llm.Message{llm.UserText("token=extrasecret")},
			}, nil
		},
	})
	enabled := true
	wrapped := WrapTool(inner, func() bool { return enabled })
	if wrapped.Name() != "demo_tool" || !wrapped.IsReadOnly(nil) || !wrapped.IsConcurrencySafe(nil) {
		t.Fatalf("wrapper did not delegate metadata")
	}
	res, err := wrapped.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Content[0].Text; strings.Contains(got, "resultsecret") || got != "password="+MaskToken {
		t.Fatalf("tool result not sanitized: %q", got)
	}
	if got := res.Extra[0].Text(); strings.Contains(got, "extrasecret") {
		t.Fatalf("tool extra not sanitized: %q", got)
	}

	enabled = false
	res, err = wrapped.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Content[0].Text != "password=resultsecret" {
		t.Fatalf("disabled wrapper changed tool result: %q", res.Content[0].Text)
	}
}

func TestRuleCatalogAndDefaults(t *testing.T) {
	catalog := RuleCatalog()
	if len(catalog) != 8 {
		t.Fatalf("expected 8 rules, got %d", len(catalog))
	}
	seen := map[string]bool{}
	for _, r := range catalog {
		if r.ID == "" || r.Name == "" || r.Description == "" {
			t.Errorf("rule metadata incomplete: %+v", r)
		}
		if seen[r.ID] {
			t.Errorf("duplicate rule id: %s", r.ID)
		}
		seen[r.ID] = true
		if !r.DefaultEnabled {
			t.Errorf("rule %s should be enabled by default", r.ID)
		}
	}
	defaults := DefaultRuleIDs()
	if len(defaults) != len(catalog) {
		t.Fatalf("DefaultRuleIDs len = %d, want %d", len(defaults), len(catalog))
	}
	for i, r := range catalog {
		if defaults[i] != r.ID {
			t.Errorf("DefaultRuleIDs[%d] = %q, want %q", i, defaults[i], r.ID)
		}
	}
	// RuleCatalog returns a copy.
	catalog[0].Name = "mutated"
	if RuleCatalog()[0].Name == "mutated" {
		t.Fatal("RuleCatalog must return a copy")
	}
	// DefaultRuleIDs returns a fresh slice.
	d1 := DefaultRuleIDs()
	d1[0] = "mutated"
	if DefaultRuleIDs()[0] == "mutated" {
		t.Fatal("DefaultRuleIDs must return a fresh slice")
	}
	// Rule IDs match the constants.
	wantIDs := []string{RulePrivateKey, RuleCredentials, RuleURLCredentials, RuleBearerJWT, RuleIDCard, RuleMobile, RuleBankCard, RuleIPAddress}
	for i, id := range wantIDs {
		if defaults[i] != id {
			t.Errorf("defaults[%d] = %q, want %q", i, defaults[i], id)
		}
	}
}

func TestMaskTextWithRuleIDsSelective(t *testing.T) {
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	cases := []struct {
		name  string
		in    string
		rules []string
		want  string
	}{
		{
			name:  "only ip_address",
			in:    "password=abc 10.0.0.5 13800138000",
			rules: []string{RuleIPAddress},
			want:  "password=abc " + IPAlias("10.0.0.5") + " 13800138000",
		},
		{
			name:  "only credentials",
			in:    "password=abc 10.0.0.5 13800138000",
			rules: []string{RuleCredentials},
			want:  "password=" + MaskToken + " 10.0.0.5 13800138000",
		},
		{
			name:  "only private_key",
			in:    pem + "\npassword=abc",
			rules: []string{RulePrivateKey},
			want:  "-----BEGIN PRIVATE KEY-----\n" + MaskToken + "\n-----END PRIVATE KEY-----\npassword=abc",
		},
		{
			name:  "only url_credentials",
			in:    "https://admin:s3cr3t@db.example.com:5432/app 10.0.0.5",
			rules: []string{RuleURLCredentials},
			want:  "https://admin:" + MaskToken + "@db.example.com:5432/app 10.0.0.5",
		},
		{
			name:  "only bearer_jwt",
			in:    "Authorization: Bearer abcdefgh1234\n" + jwt + "\npassword=abc",
			rules: []string{RuleBearerJWT},
			want:  "Authorization: Bearer " + MaskToken + "\n" + MaskToken + "\npassword=abc",
		},
		{
			name:  "only id_card",
			in:    "id 110101199003071234 phone 13800138000",
			rules: []string{RuleIDCard},
			want:  "id 110*************34 phone 13800138000",
		},
		{
			name:  "only mobile",
			in:    "id 110101199003071234 phone 13800138000",
			rules: []string{RuleMobile},
			want:  "id 110101199003071234 phone 138****8000",
		},
		{
			name:  "only bank_card",
			in:    "card 6222021234567890123 phone 13800138000",
			rules: []string{RuleBankCard},
			want:  "card 6222***********0123 phone 13800138000",
		},
		{
			name:  "empty rule list masks nothing",
			in:    "password=abc 10.0.0.5 13800138000",
			rules: []string{},
			want:  "password=abc 10.0.0.5 13800138000",
		},
		{
			name:  "unknown rule masks nothing",
			in:    "password=abc 10.0.0.5",
			rules: []string{"does_not_exist"},
			want:  "password=abc 10.0.0.5",
		},
		{
			name:  "nil rule list uses defaults",
			in:    "password=abc 10.0.0.5",
			rules: nil,
			want:  "password=" + MaskToken + " " + IPAlias("10.0.0.5"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := MaskTextWithRuleIDs(tc.in, tc.rules)
			if got != tc.want {
				t.Fatalf("MaskTextWithRuleIDs(%q, %v) = %q, want %q", tc.in, tc.rules, got, tc.want)
			}
			if again, _ := MaskTextWithRuleIDs(got, tc.rules); again != got {
				t.Fatalf("not idempotent: %q -> %q", got, again)
			}
		})
	}
}

func TestStatsRuleCountsAndTotal(t *testing.T) {
	in := strings.Join([]string{
		"password=abc",
		"mobile 13800138000",
		"ip 10.0.0.5",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"Bearer abcdefgh1234",
		"https://u:p@example.com",
		"id 110101199003071234",
		"card 6222021234567890123",
	}, "\n")
	_, stats := MaskTextWithRuleIDs(in, nil)
	rc := stats.RuleCounts()
	wants := map[string]int{
		RuleCredentials:    1,
		RuleBearerJWT:      2,
		RuleURLCredentials: 1,
		RuleIDCard:         1,
		RuleMobile:         1,
		RuleBankCard:       1,
		RuleIPAddress:      1,
	}
	for id, want := range wants {
		if rc[id] != want {
			t.Errorf("RuleCounts[%q] = %d, want %d (stats=%+v)", id, rc[id], want, stats)
		}
	}
	if _, ok := rc[RulePrivateKey]; ok {
		t.Errorf("unexpected private_key count: %d", rc[RulePrivateKey])
	}
	if _, ok := rc["asset_alias"]; ok {
		t.Errorf("unexpected asset_alias count: %d", rc["asset_alias"])
	}
	if stats.Total() != 8 {
		t.Errorf("Total() = %d, want 8", stats.Total())
	}
	stats.AssetAliases = 2
	rc = stats.RuleCounts()
	if rc["asset_alias"] != 2 {
		t.Errorf("RuleCounts[asset_alias] = %d, want 2", rc["asset_alias"])
	}
	if stats.Total() != 10 {
		t.Errorf("Total() with asset aliases = %d, want 10", stats.Total())
	}
}

func TestMaskTextWithPolicy(t *testing.T) {
	in := "password=abc 10.0.0.5"
	if got, st := MaskTextWithPolicy(in, Policy{Enabled: false, RuleIDs: []string{RuleIPAddress}}); got != in || st.Total() != 0 {
		t.Fatalf("disabled policy changed text: %q stats=%+v", got, st)
	}
	got, st := MaskTextWithPolicy(in, Policy{Enabled: true, RuleIDs: []string{RuleIPAddress}})
	if got != "password=abc "+IPAlias("10.0.0.5") || st.IPAddresses != 1 || st.KeyValues != 0 {
		t.Fatalf("policy subset failed: got=%q stats=%+v", got, st)
	}
	got, st = MaskTextWithPolicy(in, Policy{Enabled: true})
	if got != "password="+MaskToken+" "+IPAlias("10.0.0.5") || st.Total() != 2 {
		t.Fatalf("default policy failed: got=%q stats=%+v", got, st)
	}
	got, st = MaskTextWithPolicy(in, Policy{Enabled: true, RuleIDs: []string{}})
	if got != in || st.Total() != 0 {
		t.Fatalf("empty policy rules should mask nothing: got=%q stats=%+v", got, st)
	}
}

func TestSanitizeResultWithPolicy(t *testing.T) {
	res := tool.Result{
		Content: []llm.ContentBlock{llm.TextBlock("password=abc ip 10.0.0.5")},
		Extra:   []llm.Message{llm.UserText("phone 13800138000")},
	}
	out, st := SanitizeResultWithPolicy(res, Policy{Enabled: true, RuleIDs: []string{RuleCredentials}})
	if out.Content[0].Text != "password="+MaskToken+" ip 10.0.0.5" {
		t.Fatalf("content not masked by subset: %q", out.Content[0].Text)
	}
	if out.Extra[0].Text() != "phone 13800138000" {
		t.Fatalf("extra should be untouched by credentials rule: %q", out.Extra[0].Text())
	}
	if st.KeyValues != 1 || st.IPAddresses != 0 || st.Mobiles != 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if res.Content[0].Text != "password=abc ip 10.0.0.5" {
		t.Fatal("original result mutated")
	}
	off, offStats := SanitizeResultWithPolicy(res, Policy{Enabled: false})
	if off.Content[0].Text != res.Content[0].Text || off.Extra[0].Text() != res.Extra[0].Text() || offStats.Total() != 0 {
		t.Fatalf("disabled policy modified result: %+v %+v", off, offStats)
	}
}

func TestSanitizeCompletionRequestWithPolicy(t *testing.T) {
	req := llm.CompletionRequest{
		System: []string{"password=abc ip 10.0.0.5"},
		Messages: []llm.Message{
			llm.UserText("phone 13800138000 password=xyz"),
		},
	}
	out, st := SanitizeCompletionRequestWithPolicy(req, Policy{Enabled: true, RuleIDs: []string{RuleIPAddress}})
	if out.System[0] != "password=abc ip "+IPAlias("10.0.0.5") {
		t.Fatalf("system not masked with subset: %q", out.System[0])
	}
	if out.Messages[0].Text() != "phone 13800138000 password=xyz" {
		t.Fatalf("message should only apply ip rule: %q", out.Messages[0].Text())
	}
	if st.IPAddresses != 1 || st.KeyValues != 0 || st.Mobiles != 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	if req.System[0] != "password=abc ip 10.0.0.5" || req.Messages[0].Text() != "phone 13800138000 password=xyz" {
		t.Fatal("original request mutated")
	}
	off, offStats := SanitizeCompletionRequestWithPolicy(req, Policy{Enabled: false})
	if off.System[0] != req.System[0] || off.Messages[0].Text() != req.Messages[0].Text() || offStats.Total() != 0 {
		t.Fatalf("disabled policy modified request: %+v %+v", off, offStats)
	}
}

func TestWrapToolWithPolicyOnMask(t *testing.T) {
	build := func(text string) tool.CoreTool {
		return tool.Build(tool.Spec{
			Name:   "demo",
			Schema: map[string]any{"type": "object"},
			Run: func(ctx context.Context, in json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
				return tool.Result{Content: []llm.ContentBlock{llm.TextBlock(text)}}, nil
			},
		})
	}

	policy := Policy{Enabled: true, RuleIDs: []string{RuleCredentials}}
	var reported []Stats
	w := WrapToolWithPolicy(build("nothing sensitive here"), func() Policy { return policy }, func(st Stats) {
		reported = append(reported, st)
	})
	res, err := w.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Content[0].Text != "nothing sensitive here" {
		t.Fatalf("unexpected result: %q", res.Content[0].Text)
	}
	if len(reported) != 1 || reported[0].Total() != 0 {
		t.Fatalf("onMask must be called with zero stats for enabled calls: %+v", reported)
	}

	policy = Policy{Enabled: true, RuleIDs: []string{RuleIPAddress}}
	w = WrapToolWithPolicy(build("password=abc ip 10.0.0.5"), func() Policy { return policy }, func(st Stats) {
		reported = append(reported, st)
	})
	res, err = w.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Content[0].Text != "password=abc ip "+IPAlias("10.0.0.5") {
		t.Fatalf("subset policy not applied: %q", res.Content[0].Text)
	}
	if len(reported) != 2 || reported[1].IPAddresses != 1 || reported[1].KeyValues != 0 {
		t.Fatalf("unexpected stats reported: %+v", reported)
	}

	policy = Policy{Enabled: false}
	res, err = w.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Content[0].Text != "password=abc ip 10.0.0.5" {
		t.Fatalf("disabled policy changed output: %q", res.Content[0].Text)
	}
	if len(reported) != 2 {
		t.Fatalf("onMask should not be called while disabled: %d calls", len(reported))
	}

	// A nil policy function defaults to enabled with all default rules.
	reported = nil
	w = WrapToolWithPolicy(build("password=abc ip 10.0.0.5"), nil, func(st Stats) { reported = append(reported, st) })
	res, err = w.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Content[0].Text != "password="+MaskToken+" ip "+IPAlias("10.0.0.5") {
		t.Fatalf("nil policy should apply defaults: %q", res.Content[0].Text)
	}
	if len(reported) != 1 || reported[0].Total() != 2 {
		t.Fatalf("unexpected nil-policy stats: %+v", reported)
	}
}

func TestWrapToolPreservesAcceptsRawInput(t *testing.T) {
	raw := tool.Build(tool.Spec{
		Name:     "raw_tool",
		Schema:   map[string]any{"type": "object"},
		RawInput: true,
		Run: func(ctx context.Context, in json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			return tool.Text("ok"), nil
		},
	})
	wrapped := WrapTool(raw, func() bool { return true })
	r, ok := wrapped.(interface{ AcceptsRawInput() bool })
	if !ok || !r.AcceptsRawInput() {
		t.Fatalf("raw input capability not preserved: ok=%v", ok)
	}
	plain := tool.Build(tool.Spec{
		Name:   "plain_tool",
		Schema: map[string]any{"type": "object"},
		Run: func(ctx context.Context, in json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			return tool.Text("ok"), nil
		},
	})
	pw := WrapTool(plain, func() bool { return true })
	p, ok := pw.(interface{ AcceptsRawInput() bool })
	if ok && p.AcceptsRawInput() {
		t.Fatal("plain tool should not report raw input support")
	}
}

func TestWrapProviderWithPolicyOnMask(t *testing.T) {
	inner := &mockProvider{}
	policy := Policy{Enabled: true, RuleIDs: []string{RuleIPAddress}}
	var reported []Stats
	p := WrapProviderWithPolicy(inner, func() Policy { return policy }, func(st Stats) {
		reported = append(reported, st)
	})
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("password=abc ip 10.0.0.5")}}
	if _, _, _, err := p.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if got := inner.lastCompleteReq.Messages[0].Text(); got != "password=abc ip "+IPAlias("10.0.0.5") {
		t.Fatalf("subset policy not applied: %q", got)
	}
	if len(reported) != 1 || reported[0].IPAddresses != 1 || reported[0].KeyValues != 0 {
		t.Fatalf("unexpected stats: %+v", reported)
	}

	policy = Policy{Enabled: false}
	if _, _, _, err := p.Complete(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if inner.lastCompleteReq.Messages[0].Text() != "password=abc ip 10.0.0.5" {
		t.Fatal("disabled policy changed request")
	}
	if len(reported) != 1 {
		t.Fatalf("onMask should not fire while disabled: %d", len(reported))
	}

	policy = Policy{Enabled: true}
	for range p.Stream(context.Background(), req) {
	}
	if len(reported) != 2 || reported[1].Total() != 2 {
		t.Fatalf("stream sanitize stats missing: %+v", reported)
	}
	if got := inner.lastStreamReq.Messages[0].Text(); got != "password="+MaskToken+" ip "+IPAlias("10.0.0.5") {
		t.Fatalf("stream request not sanitized with defaults: %q", got)
	}
}

func TestMaskIPDoesNotTouchClauseNumbers(t *testing.T) {
	in := "条款 8.1.4.2、8.1.10.1 与 7.1.2.3；内核 6.6.87.2；服务器 10.0.0.5"
	got, st := MaskTextWithRuleIDs(in, []string{RuleIPAddress})
	for _, keep := range []string{"8.1.4.2", "8.1.10.1", "7.1.2.3", "6.6.87.2"} {
		if !strings.Contains(got, keep) {
			t.Fatalf("clause/version %s was masked: %q", keep, got)
		}
	}
	if !strings.Contains(got, IPAlias("10.0.0.5")) || st.IPAddresses != 1 {
		t.Fatalf("server IP not masked correctly: %q stats=%+v", got, st)
	}
}
