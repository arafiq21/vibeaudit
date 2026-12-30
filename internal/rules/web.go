package rules

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type Finding struct {
	Commit   string `json:"commit,omitempty"`
	Path     string `json:"path,omitempty"`
	Line     int    `json:"line,omitempty"`
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix,omitempty"`
}

func check(id string, ok bool, level, good, bad, fix string) Finding {
	if ok {
		return Finding{"", "", 0, id, "PASS", good, ""}
	}
	return Finding{"", "", 0, id, level, bad, fix}
}

func directives(s string) map[string][]string {
	m := map[string][]string{}
	for _, part := range strings.Split(strings.ToLower(s), ";") {
		f := strings.Fields(part)
		if len(f) > 0 {
			if _, exists := m[f[0]]; !exists {
				m[f[0]] = f[1:]
			}
		}
	}
	return m
}

func restricted(v []string) bool {
	if len(v) == 0 {
		return false
	}
	for _, s := range v {
		if s != "'self'" && s != "'none'" {
			return false
		}
	}
	return true
}

func hsts(s string) bool {
	seen := false
	for _, p := range strings.Split(s, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		if !strings.EqualFold(strings.TrimSpace(k), "max-age") {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == 34 && v[len(v)-1] == 34 {
			v = v[1 : len(v)-1]
		}
		n, e := strconv.ParseUint(v, 10, 64)
		if seen || e != nil || n < 31536000 {
			return false
		}
		seen = true
	}
	return seen
}

func Headers(h http.Header, secure bool) []Finding {
	one := func(k string) string {
		v := h.Values(k)
		if len(v) != 1 {
			return ""
		}
		return strings.TrimSpace(strings.ToLower(v[0]))
	}
	c := directives(one("Content-Security-Policy"))
	src := func(k string) []string {
		if v, ok := c[k]; ok {
			return v
		}
		return c["default-src"]
	}
	strong := restricted(src("script-src")) && restricted(src("object-src")) && restricted(c["base-uri"])
	for _, k := range []string{"script-src-elem", "script-src-attr"} {
		if v, ok := c[k]; ok {
			strong = strong && restricted(v)
		}
	}
	x := one("X-Frame-Options")
	framed := x == "deny" || x == "sameorigin"
	frameFix := "X-Frame-Options: DENY"
	if ancestors, ok := c["frame-ancestors"]; ok {
		framed = restricted(ancestors)
		frameFix = "Set frame-ancestors 'none' in the existing Content-Security-Policy."
	}
	ref := one("Referrer-Policy")
	pp := map[string]string{}
	for _, p := range strings.Split(strings.Join(h.Values("Permissions-Policy"), ","), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		pp[k] = strings.TrimSpace(v)
	}
	out := []Finding{
		check("CSP", strong, "HIGH", "Script, object and base sources meet the local-only baseline", "Missing, complex or outside local-only baseline. Review nonces and required sources.", "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
		check("HSTS", secure && hsts(one("Strict-Transport-Security")), "MEDIUM", "HTTPS with at least one year of HSTS", "Requires HTTPS and one max-age of at least one year", "Strict-Transport-Security: max-age=31536000"),
		check("X-Frame-Options", framed, "MEDIUM", "Framing restricted by XFO or CSP", "No recognized framing restriction", frameFix),
		check("X-Content-Type-Options", one("X-Content-Type-Options") == "nosniff", "MEDIUM", "MIME sniffing restricted", "Expected nosniff", "X-Content-Type-Options: nosniff"),
		check("Referrer-Policy", ref == "strict-origin-when-cross-origin" || ref == "strict-origin" || ref == "no-referrer" || ref == "same-origin", "MEDIUM", "Cross-origin referrer limited", "Set an explicit restrictive policy", "Referrer-Policy: strict-origin-when-cross-origin"),
		check("Permissions-Policy", pp["camera"] == "()" && pp["microphone"] == "()" && pp["geolocation"] == "()", "MEDIUM", "Camera, microphone and location disabled", "Review required device capabilities", "Permissions-Policy: camera=(), microphone=(), geolocation=()"),
	}
	return append(out, cors(h))
}

func cors(h http.Header) Finding {
	a := h.Values("Access-Control-Allow-Origin")
	if len(a) == 0 {
		return Finding{"", "", 0, "CORS", "PASS", "No cross-origin grant observed on this response", ""}
	}
	v := strings.TrimSpace(a[0])
	u, e := url.Parse(v)
	valid := len(a) == 1 && e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && v == "https://"+u.Host && !strings.Contains(v, ",")
	detail := "Review wildcard, opaque, insecure or invalid origin"
	if v == "*" && h.Get("Access-Control-Allow-Credentials") == "true" {
		detail = "Browsers reject wildcard credentialed reads. Noncredentialed reads may still be public."
	}
	return check("CORS", valid, "MEDIUM", "Single HTTPS origin observed. Trust and reflection unverified.", detail, "For private same-origin routes, remove Access-Control-Allow-Origin and Access-Control-Allow-Credentials.")
}
