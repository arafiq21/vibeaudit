package scanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestVerified(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	}))
	defer s.Close()
	r := scan(context.Background(), s.URL+"/private?key=secret", s.Client().Transport)
	data, _ := json.Marshal(r)
	if r.Score == nil || *r.Score != 100 || strings.Contains(string(data), "secret") {
		t.Fatal(string(data))
	}
	r = Live(context.Background(), s.URL)
	if r.Score != nil || len(r.Findings) != 1 || r.Findings[0].Severity != "CRITICAL" {
		t.Fatal(r)
	}
}

func TestDowngrade(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "http://"+r.Host, 302)
	}))
	defer s.Close()
	r := scan(context.Background(), s.URL, s.Client().Transport)
	if calls.Load() != 1 || r.Score != nil || len(r.Findings) != 1 || r.Findings[0].ID != "Redirect" {
		t.Fatal(r)
	}
}

func TestPlain(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://other.invalid", 301)
			return
		}
		if r.URL.Path == "/error" {
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	r := Live(context.Background(), s.URL)
	if r.Score == nil || *r.Score != 5 {
		t.Fatal(r)
	}
	for _, p := range []string{"/redirect", "/error"} {
		if r := Live(context.Background(), s.URL+p); r.Score != nil || r.Error == "" {
			t.Fatal(r)
		}
	}
}
