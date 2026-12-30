package rules

import (
	"path/filepath"
	"regexp"
	"strings"
)

type sourceRule struct {
	pattern                *regexp.Regexp
	id, level, detail, fix string
}

var jsRules = []sourceRule{
	{regexp.MustCompile(`\bdangerouslySetInnerHTML\s*=`), "REACT-HTML", "MEDIUM", "Review HTML inserted without React escaping", "Render text as <div>{value}</div> or sanitize required markup before insertion."},
	{regexp.MustCompile("(?is)\\b(?:query|execute|raw|\\$queryRawUnsafe)\\s*\\(\\s*(?:\x60[^`]{0,800}\\$\\{|[\"'][^\"']{0,800}[\"']\\s*\\+)"), "SQL-DYNAMIC", "HIGH", "SQL call builds a dynamic string", "For PostgreSQL use await db.query('SELECT * FROM users WHERE id = $1', [id])."},
	{regexp.MustCompile(`(?i)(?:access-control-allow-origin["']?|\borigin["']?)\s*[:,=]\s*["']\*["']`), "CORS-WILDCARD", "MEDIUM", "Review wildcard origin on private routes", "For a same-origin route remove Access-Control-Allow-Origin. Otherwise allow only trusted origins."},
	{regexp.MustCompile(`\bNEXT_PUBLIC_[A-Z0-9_]*(?:SERVICE_ROLE(_KEY)?|SECRET_KEY|PRIVATE_KEY)\b`), "NEXT-PUBLIC", "HIGH", "Privileged variable name exposed to client bundling", "Use process.env.SUPABASE_SERVICE_ROLE_KEY only in server code. Remove public references and rebuild."},
}
var sqlRules = []sourceRule{
	{regexp.MustCompile(`(?i)\bdisable\s+row\s+level\s+security\b`), "DB-RLS", "HIGH", "Migration disables row level security", "Enable row level security on the affected table and add scoped policies before granting API access."},
	{regexp.MustCompile(`(?is)\bcreate\s+policy\b[^;]{0,800}\b(?:using|with\s+check)\s*\(\s*true\s*\)`), "DB-POLICY", "MEDIUM", "Policy has an unconditional predicate", "Review roles and operation. For user-owned rows consider USING ((select auth.uid()) = user_id)."},
}
var workerRules = []sourceRule{
	{regexp.MustCompile(`(?im)^\s*["']?[\w-]*(?:SECRET|TOKEN|API_KEY|PRIVATE_KEY)["']?\s*[:=]\s*["'][^"'\n]+["']`), "WORKER-VARS", "MEDIUM", "Possible plaintext secret in Wrangler configuration", "Remove the literal and use npx wrangler secret put API_KEY with the actual binding name."},
}
var handler = regexp.MustCompile(`\b(?:POST|handler|onRequestPost|fetch)\b|\.post\s*\(|export\s+default`)
var verify = regexp.MustCompile(`\b(?:constructEvent(?:Async)?|verifySignature|verifyWebhook|verifyWebhookSignature|verify|timingSafeEqual)\s*\(`)
var comments = regexp.MustCompile(`(?s)/\*.*?\*/|(?m)^[ \t]*//[^\n]*`)

// Source reports the first occurrence of each review signal per file.
func Source(path string, data []byte) []Finding {
	lower := strings.ToLower(path)
	var set []sourceRule
	js := false
	switch filepath.Ext(lower) {
	case ".tsx", ".ts", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts":
		set = jsRules
		js = true
	case ".sql":
		set = sqlRules
	default:
		switch filepath.Base(lower) {
		case "wrangler.toml", "wrangler.json", "wrangler.jsonc":
			set = workerRules
		default:
			return nil
		}
	}
	text := string(data)
	if js {
		text = comments.ReplaceAllStringFunc(text, func(s string) string { return strings.Repeat("\n", strings.Count(s, "\n")) })
	}
	var out []Finding
	add := func(i int, id, level, msg, fix string) {
		out = append(out, Finding{Line: 1 + strings.Count(text[:i], "\n"), ID: id, Severity: level, Detail: msg, Fix: fix})
	}
	for _, r := range set {
		if pos := r.pattern.FindStringIndex(text); pos != nil {
			add(pos[0], r.id, r.level, r.detail, r.fix)
		}
	}
	if js && (strings.Contains(lower, "webhook") || strings.Contains(text, "/webhook")) && !verify.MatchString(text) {
		if pos := handler.FindStringIndex(text); pos != nil {
			add(pos[0], "WEBHOOK-VERIFY", "MEDIUM", "No familiar signature verification call in this webhook file. Check middleware.", "Verify the raw body before processing. Stripe uses stripe.webhooks.constructEvent(rawBody, signature, secret). Resend uses resend.webhooks.verify({ payload, headers, webhookSecret }). Reject verification failures.")
		}
	}
	return out
}
