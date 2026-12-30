package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/arafiq21/vibeaudit/internal/rules"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Result struct {
	Coverage *Coverage       `json:"coverage,omitempty"`
	Target   string          `json:"target"`
	Status   int             `json:"status,omitempty"`
	Score    *int            `json:"score"`
	Findings []rules.Finding `json:"findings"`
	Error    string          `json:"error,omitempty"`
}

func Live(ctx context.Context, target string) Result {
	t := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxResponseHeaderBytes: 128 << 10, DisableCompression: true}
	defer t.CloseIdleConnections()
	return scan(ctx, target, t)
}

func scan(ctx context.Context, target string, t http.RoundTripper) Result {
	var r Result
	fail := func(msg string) Result { r.Error = msg; return r }
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return fail("Supply an absolute HTTP(S) URL without user information")
	}
	r.Target = u.Scheme + "://" + u.Host
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	upgrade := u.Scheme == "http"
	var expiry time.Time
	for hop := 0; hop <= 8; hop++ {
		req, e := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
		if e != nil {
			return fail("Invalid request URL")
		}
		req.Header.Set("User-Agent", "VibeAudit/1")
		res, e := t.RoundTrip(req)
		if e != nil {
			var cert *tls.CertificateVerificationError
			if errors.As(e, &cert) {
				r.Findings = append(r.Findings, rules.Finding{ID: "TLS", Severity: "CRITICAL", Detail: "Certificate verification failed", Fix: "Verify hostname, validity dates and the full trust chain."})
				return fail("TLS verification stopped the scan")
			}
			if ctx.Err() != nil {
				return fail(ctx.Err().Error())
			}
			return fail("Request failed. Check DNS, connectivity and TLS configuration.")
		}
		res.Body.Close()
		r.Status = res.StatusCode
		if res.TLS != nil {
			d := res.TLS.PeerCertificates[0].NotAfter
			if expiry.IsZero() || d.Before(expiry) {
				expiry = d
			}
		}
		switch res.StatusCode {
		case 301, 302, 303, 307, 308:
			next, e := res.Location()
			if e != nil || next.User != nil {
				return fail("Invalid redirect")
			}
			if u.Scheme == "https" && next.Scheme == "http" {
				r.Findings = append(r.Findings, rules.Finding{ID: "Redirect", Severity: "CRITICAL", Detail: "HTTPS redirects to plaintext HTTP", Fix: "Use an HTTPS Location header."})
				return fail("Downgrade blocked")
			}
			if next.Scheme != "https" || !strings.EqualFold(next.Hostname(), u.Hostname()) || (next.Port() != u.Port() && next.Port() != "" && next.Port() != "443") {
				return fail("Redirect outside scope. Supply the intended HTTPS URL directly.")
			}
			u = next
			continue
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			return fail("Expected a 2xx response")
		}
		if expiry.IsZero() {
			r.Findings = append(r.Findings, rules.Finding{ID: "TLS", Severity: "CRITICAL", Detail: "Plaintext response", Fix: "Enable HTTPS and redirect HTTP to HTTPS with status 308."})
		} else {
			f := rules.Finding{ID: "TLS", Severity: "PASS", Detail: fmt.Sprintf("Verified. Earliest leaf expiry %s", expiry.UTC().Format(time.RFC3339))}
			if time.Until(expiry) < 14*24*time.Hour {
				f.Severity = "HIGH"
				f.Fix = "Renew the certificate within 14 days and before expiry."
			}
			r.Findings = append(r.Findings, f)
			if upgrade {
				r.Findings = append(r.Findings, rules.Finding{ID: "Redirect", Severity: "MEDIUM", Detail: "Initial request used plaintext before HTTPS upgrade", Fix: "Use https:// links directly."})
			}
		}
		r.Findings = append(r.Findings, rules.Headers(res.Header, res.TLS != nil)...)
		r.grade()
		return r
	}
	return fail("Redirect limit exceeded")
}

func (r *Result) grade() {
	score := 100
	for _, f := range r.Findings {
		switch f.Severity {
		case "CRITICAL":
			score -= 50
		case "HIGH":
			score -= 20
		case "MEDIUM":
			score -= 5
		}
	}
	score = max(0, score)
	r.Score = &score
}
