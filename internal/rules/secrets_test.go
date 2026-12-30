package rules

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestProviders(t *testing.T) {
	suffix := strings.Repeat("Q", 40)
	for prefix, id := range map[string]string{"re_": "RESEND", "sk_test_": "STRIPE", "sb_secret_": "SUPABASE", "sk-ant-": "ANTHROPIC", "sk-proj-": "OPENAI"} {
		hits := Secrets(prefix + suffix)
		if len(hits) != 1 || hits[0].ID != "SECRET-"+id {
			t.Error(prefix)
		}
	}
	if v := Secrets("AKIA" + suffix[:16]); len(v) != 1 || v[0].Severity != "MEDIUM" {
		t.Error("ID")
	}
	for _, role := range []string{"anon", "service_role"} {
		token := "eyJx." + base64.RawURLEncoding.EncodeToString([]byte(`{"role":"`+role+`"}`)) + ".xyz"
		if (len(Secrets(token)) > 0) != (role == "service_role") {
			t.Error(role)
		}
	}
	s := "abcdefghijklmnopqrstuvwxyz"
	if len(Secrets("API_KEY=sb_publishable_"+s)) != 0 || len(Secrets("SECRET="+s)) != 1 || len(Secrets("TOKEN="+suffix)) != 0 {
		t.Error("entropy")
	}
}
