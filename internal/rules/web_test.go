package rules

import (
	"net/http"
	"testing"
)

func TestWeak(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Security-Policy", "default-src 'self'; base-uri 'self'; script-src * 'unsafe-inline'")
	h.Add("Strict-Transport-Security", "max-age=31536000")
	h.Add("Strict-Transport-Security", "max-age=0")
	h.Set("X-Frame-Options", "ALLOWALL")
	h.Set("X-Content-Type-Options", "off")
	h.Set("Referrer-Policy", "unsafe-url")
	h.Set("Permissions-Policy", "camera=*, microphone=(), geolocation=()")
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Credentials", "true")
	for _, f := range Headers(h, true) {
		if f.Severity == "PASS" || f.Fix == "" {
			t.Error(f)
		}
	}
}
