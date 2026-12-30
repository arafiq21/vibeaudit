package rules

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"regexp"
	"strings"
)

var providers = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"STRIPE", regexp.MustCompile(`\b(?:(?:sk|rk)_(?:live|test)|whsec)_[A-Za-z0-9]{16,}`)},
	{"RESEND", regexp.MustCompile(`\bre_[A-Za-z0-9_-]{24,}`)},
	{"SUPABASE", regexp.MustCompile(`\bsb_secret_[A-Za-z0-9_-]{16,}`)},
	{"ANTHROPIC", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{24,}`)},
	{"OPENAI", regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{32,}`)},
	{"AWS-ID", regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)},
}
var jwt = regexp.MustCompile(`\beyJ[\w-]+\.([\w-]+)\.[\w-]+`)
var assignment = regexp.MustCompile(`(?i)(?:api[_-]?key|token|password|secret(?:_access_key|_key)?|service_role_key)["']?\s*[:=]\s*["']?([a-z0-9_+/=-]{24,})`)

func serviceRole(line string) bool {
	for _, m := range jwt.FindAllStringSubmatch(line, -1) {
		b, e := base64.RawURLEncoding.DecodeString(m[1])
		var claim struct{ Role string }
		if e == nil && json.Unmarshal(b, &claim) == nil && claim.Role == "service_role" {
			return true
		}
	}
	return false
}

func entropy(s string) float64 {
	var counts [256]int
	for i := range s {
		counts[s[i]]++
	}
	h := 0.0
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(s))
			h -= p * math.Log2(p)
		}
	}
	return h
}

// Secrets emits one finding per provider per line, without retaining matched text.
func Secrets(line string) []Finding {
	var out []Finding
	for _, p := range providers {
		hit := p.pattern.MatchString(line)
		if p.name == "SUPABASE" && !hit {
			hit = serviceRole(line)
		}
		if p.name == "OPENAI" && hit {
			hit = false
			for _, s := range p.pattern.FindAllString(line, -1) {
				if !strings.HasPrefix(s, "sk-ant-") {
					hit = true
					break
				}
			}
		}
		if !hit {
			continue
		}
		f := Finding{ID: "SECRET-" + p.name, Severity: "HIGH", Detail: "Possible hardcoded credential", Fix: "If exposed, rotate the credential. Move it into a server-side secret store and remove the literal."}
		if p.name == "AWS-ID" {
			f.Severity = "MEDIUM"
			f.Detail = "AWS access key ID alone cannot authenticate"
			f.Fix = "Check for an accompanying secret and prefer IAM roles."
		}
		if strings.Contains(line, "NEXT_PUBLIC_") && p.name != "AWS-ID" {
			f.Severity = "CRITICAL"
			f.Detail = "Possible secret alongside a public Next.js variable"
			f.Fix = "Remove the NEXT_PUBLIC_ prefix, move usage server-side, rotate exposed keys and rebuild."
		}
		out = append(out, f)
	}
	if len(out) == 0 && !strings.Contains(line, "sb_publishable_") && !jwt.MatchString(line) {
		for _, m := range assignment.FindAllStringSubmatch(line, -1) {
			if entropy(m[1]) >= 4.0 {
				return []Finding{{ID: "SECRET-ENTROPY", Severity: "MEDIUM", Detail: "High-entropy literal assigned to a credential-like name", Fix: "Confirm whether this is secret. If so, rotate exposed values and use a runtime secret binding."}}
			}
		}
	}
	return out
}
