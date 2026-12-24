// Package sensitive implements a deterministic, dependency-free
// transformation layer that masks secrets and personal information before
// content is handed to a language model (or any other downstream sink).
//
// The transformations are intentionally conservative: they never mask
// ordinary prose such as "password policy", IP addresses are replaced by a
// stable hash token, and applying them twice yields the same result as
// applying them once.
package sensitive

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// MaskToken is the replacement inserted for masked values. It is stable: the
// patterns never match inside the token itself, which keeps MaskText
// idempotent.
const MaskToken = "[已脱敏]"

var (
	pemBeginRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	pemEndRe   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	urlCredRe = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@`)

	jsonKVRe = regexp.MustCompile(`(?i)"(\s*` + secretKeyPattern + `\s*)"(\s*:\s*)"((?:[^"\\]|\\.)*)"`)

	assignKVRe = regexp.MustCompile(`(?i)(\b` + secretKeyPattern + `\b)(\s*=\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s,;&"'}\[]+)`)

	colonKVRe = regexp.MustCompile(`(?i)(\b` + secretKeyPattern + `\b)(\s*[:：]\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\r\n]+)`)

	cliFlagRe = regexp.MustCompile(`(?i)(--?` + secretKeyPattern + `\b)(\s+)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\S+)`)

	bearerRe = regexp.MustCompile(`(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=\-]{8,})`)

	jwtRe = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b`)

	idCardRe = regexp.MustCompile(`\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`)

	bankCardRe = regexp.MustCompile(`\b\d{16,19}\b`)

	mobileRe = regexp.MustCompile(`\b1[3-9]\d{9}\b`)

	ipv4Re = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
)

// secretKeyPattern matches sensitive key names, optionally prefixed by a
// namespace segment (e.g. DB_PASSWORD, ssh_passphrase, --api-key). Longer
// alternatives are listed first so the regexp engine prefers them.
const secretKeyPattern = `(?:[a-z0-9]+[_-])?(?:private[_-]?key|secret[_-]?key|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|access[_-]?key|session[_-]?id|passphrase|password|passwd|pwd|credentials?|authorization|cookie|secret|token)`

// MaskText masks secrets and personal information in text using the default
// rule set (including ip_address). Newlines and the overall structure of the
// input are preserved.
func MaskText(text string) string {
	out, _ := MaskTextWithRuleIDs(text, nil)
	return out
}

// MaskTextWithStats behaves like MaskText and additionally returns counts of
// the number of items masked in each category.
func MaskTextWithStats(text string) (string, Stats) {
	return MaskTextWithRuleIDs(text, nil)
}

// MaskTextWithRuleIDs masks text using only the given rule IDs. A nil ruleIDs
// slice selects the default rule set; a non-nil empty slice masks nothing.
func MaskTextWithRuleIDs(text string, ruleIDs []string) (string, Stats) {
	if text == "" {
		return text, Stats{}
	}
	return maskText(text, enabledRuleSet(ruleIDs, nil, nil), nil)
}

// MaskTextWithRuleSet masks text using the selected rule IDs together with
// custom regex rules and disabled built-in rule IDs.
func MaskTextWithRuleSet(text string, ruleIDs []string, custom []Rule, disabled []string) (string, Stats) {
	if text == "" {
		return text, Stats{}
	}
	return maskText(text, enabledRuleSet(ruleIDs, custom, disabled), custom)
}

// MaskTextWithPolicy masks text when the policy is enabled, applying its rule
// selection. A disabled policy returns the input unchanged.
func MaskTextWithPolicy(text string, p Policy) (string, Stats) {
	if !p.Enabled {
		return text, Stats{}
	}
	return MaskTextWithRuleSet(text, p.RuleIDs, p.CustomRules, p.DisabledRules)
}

func maskText(text string, rules map[string]bool, custom []Rule) (string, Stats) {
	var stats Stats
	if text == "" {
		return text, stats
	}

	out := text
	if rules[RulePrivateKey] {
		out = maskPEMBlocks(out, &stats)
	}

	if rules[RuleURLCredentials] {
		// URL credentials before anything else so user:pass@host is treated as
		// a unit and the password never falls through to numeric PII patterns.
		out = urlCredRe.ReplaceAllStringFunc(out, func(m string) string {
			sub := urlCredRe.FindStringSubmatch(m)
			if len(sub) != 4 {
				return m
			}
			if sub[3] == MaskToken {
				return m
			}
			stats.URLCreds++
			before := sub[1] + sub[2] + ":***@"
			after := sub[1] + sub[2] + ":" + MaskToken + "@"
			stats.AddSample(RuleURLCredentials, before+" → "+after)
			return sub[1] + sub[2] + ":" + MaskToken + "@"
		})
	}

	if rules[RuleCredentials] {
		out = replaceSecretValues(out, jsonKVRe, &stats, func(match []string) string {
			key, sep, val := match[1], match[2], match[3]
			if val == "" || val == MaskToken {
				return match[0]
			}
			stats.KeyValues++
			before := `"` + key + `"` + sep + `"***"`
			after := `"` + key + `"` + sep + `"` + MaskToken + `"`
			stats.AddSample(RuleCredentials, before+" → "+after)
			return after
		})
		out = replaceSecretValues(out, assignKVRe, &stats, func(match []string) string {
			key, sep, val := match[1], match[2], match[3]
			if maskedValue(val) {
				return match[0]
			}
			stats.KeyValues++
			after := key + sep + keepQuotes(val, MaskToken)
			stats.AddSample(RuleCredentials, key+sep+keepQuotes(val, "***")+" → "+after)
			return after
		})
		out = replaceSecretValues(out, colonKVRe, &stats, func(match []string) string {
			key, sep, val := match[1], match[2], match[3]
			if maskedValue(val) {
				return match[0]
			}
			stats.KeyValues++
			after := key + sep + keepQuotes(val, MaskToken)
			stats.AddSample(RuleCredentials, key+sep+keepQuotes(val, "***")+" → "+after)
			return after
		})
		out = replaceSecretValues(out, cliFlagRe, &stats, func(match []string) string {
			flag, sep, val := match[1], match[2], match[3]
			if maskedValue(val) {
				return match[0]
			}
			stats.KeyValues++
			after := flag + sep + keepQuotes(val, MaskToken)
			stats.AddSample(RuleCredentials, flag+sep+keepQuotes(val, "***")+" → "+after)
			return after
		})
	}

	if rules[RuleBearerJWT] {
		out = bearerRe.ReplaceAllStringFunc(out, func(m string) string {
			sub := bearerRe.FindStringSubmatch(m)
			if len(sub) != 3 {
				return m
			}
			if sub[2] == MaskToken {
				return m
			}
			stats.BearerTokens++
			stats.AddSample(RuleBearerJWT, sub[1]+" *** → "+sub[1]+" "+MaskToken)
			return sub[1] + " " + MaskToken
		})

		out = jwtRe.ReplaceAllStringFunc(out, func(m string) string {
			if m == MaskToken {
				return m
			}
			stats.JWTs++
			stats.AddSample(RuleBearerJWT, "JWT *** → "+MaskToken)
			return MaskToken
		})
	}

	if rules[RuleIDCard] {
		out = idCardRe.ReplaceAllStringFunc(out, func(m string) string {
			r := []rune(m)
			if len(r) != 18 {
				return m
			}
			stats.IDCards++
			masked := string(r[:3]) + strings.Repeat("*", 13) + string(r[16:])
			stats.AddSample(RuleIDCard, m+" → "+masked)
			return masked
		})
	}

	if rules[RuleBankCard] {
		out = bankCardRe.ReplaceAllStringFunc(out, func(m string) string {
			r := []rune(m)
			if len(r) < 16 {
				return m
			}
			stats.BankCards++
			masked := string(r[:4]) + strings.Repeat("*", len(r)-8) + string(r[len(r)-4:])
			stats.AddSample(RuleBankCard, m+" → "+masked)
			return masked
		})
	}

	if rules[RuleMobile] {
		out = mobileRe.ReplaceAllStringFunc(out, func(m string) string {
			r := []rune(m)
			if len(r) != 11 {
				return m
			}
			stats.Mobiles++
			masked := string(r[:3]) + "****" + string(r[7:])
			stats.AddSample(RuleMobile, m+" → "+masked)
			return masked
		})
	}

	if rules[RuleIPAddress] {
		out = ipv4Re.ReplaceAllStringFunc(out, func(m string) string {
			if looksLikeClauseNumber(m) {
				return m
			}
			stats.IPAddresses++
			alias := IPAlias(m)
			stats.AddSample(RuleIPAddress, m+" → "+alias)
			return alias
		})
	}

	// User-defined regex rules run after the built-in masks. Each match uses a
	// literal replacement (empty replacement falls back to the mask token).
	for _, cr := range custom {
		if cr.ID == "" || !rules[cr.ID] || strings.TrimSpace(cr.Pattern) == "" {
			continue
		}
		re, err := regexp.Compile(cr.Pattern)
		if err != nil {
			continue
		}
		replacement := cr.Replacement
		if replacement == "" {
			replacement = MaskToken
		}
		out = re.ReplaceAllStringFunc(out, func(m string) string {
			if m == "" || m == replacement || strings.Contains(m, MaskToken) {
				return m
			}
			stats.AddCustom(cr.ID, 1)
			stats.AddSample(cr.ID, m+" → "+replacement)
			return replacement
		})
	}

	return out, stats
}

// looksLikeClauseNumber reports whether a dotted quad is likely a standard
// clause or version number (e.g. 8.1.4.2, 8.1.10.1, 6.6.87.2). Clauses start
// with a single-digit chapter number; private/loopback IPv4 ranges (10.x,
// 127.x, 172.16-31.x, 192.168.x, 169.254.x, 100.64-127.x) are always masked.
func looksLikeClauseNumber(ip string) bool {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return false
	}
	return len(parts[0]) == 1
}

// IPAlias returns the stable masked alias for an IPv4 address: the first 8 hex
// characters of its SHA-256 digest, formatted as [IP-xxxxxxxx].
func IPAlias(ip string) string {
	sum := sha256.Sum256([]byte(ip))
	return "[IP-" + hex.EncodeToString(sum[:])[:8] + "]"
}

// replaceSecretValues runs a regexp whose first three groups are key, separator
// and value, replacing each match through fn while preserving surrounding text.
func replaceSecretValues(text string, re *regexp.Regexp, stats *Stats, fn func(match []string) string) string {
	return re.ReplaceAllStringFunc(text, func(m string) string {
		sub := re.FindStringSubmatch(m)
		if len(sub) != 4 {
			return m
		}
		return fn(sub)
	})
}

// maskedValue reports whether a raw value token is already masked (or empty),
// which keeps the transformation idempotent.
func maskedValue(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return true
	}
	v = strings.Trim(v, `"'`)
	if v == MaskToken || strings.HasPrefix(v, "••") {
		return true
	}
	return false
}

// keepQuotes wraps replacement in the same quote style as value, if any.
func keepQuotes(value, replacement string) string {
	if len(value) >= 2 {
		switch {
		case value[0] == '"' && value[len(value)-1] == '"':
			return `"` + replacement + `"`
		case value[0] == '\'' && value[len(value)-1] == '\'':
			return `'` + replacement + `'`
		}
	}
	return replacement
}

// maskPEMBlocks replaces the body of every PEM private-key block (closed or
// truncated at end of input) with MaskToken while keeping begin/end markers.
func maskPEMBlocks(text string, stats *Stats) string {
	if !strings.Contains(text, "PRIVATE KEY-----") {
		return text
	}
	const replacement = "-----BEGIN PRIVATE KEY-----\n" + MaskToken + "\n-----END PRIVATE KEY-----"
	var b strings.Builder
	pos := 0
	for {
		loc := pemBeginRe.FindStringIndex(text[pos:])
		if loc == nil {
			b.WriteString(text[pos:])
			break
		}
		beginStart := pos + loc[0]
		beginEnd := pos + loc[1]
		b.WriteString(text[pos:beginStart])
		endLoc := pemEndRe.FindStringIndex(text[beginEnd:])
		stats.PrivateKeys++
		stats.AddSample(RulePrivateKey, text[beginStart:beginEnd]+" *** → "+MaskToken)
		b.WriteString(replacement)
		if endLoc == nil {
			// Unterminated key block: mask everything to the end of the text.
			pos = len(text)
			break
		}
		pos = beginEnd + endLoc[1]
	}
	return b.String()
}
