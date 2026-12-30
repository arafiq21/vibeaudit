package report

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/arafiq21/vibeaudit/internal/scanner"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepository(t *testing.T) {
	dir := t.TempDir()
	key := "sk_live_" + strings.Repeat("X", 32)
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("# test\nNEXT_PUBLIC_KEY="+key), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "node_modules"), 0700); err != nil {
		t.Fatal(err)
	}
	r := scanner.Repository(context.Background(), dir)
	if r.Error != "" || r.Coverage.Files != 1 || r.Coverage.Excluded != 1 || len(r.Findings) != 1 || r.Findings[0].Line != 2 || r.Findings[0].Severity != "CRITICAL" {
		t.Fatal(r)
	}
	for _, machine := range []bool{false, true} {
		var b bytes.Buffer
		if err := Write(&b, r, machine, false); err != nil || strings.Contains(b.String(), key) || !strings.Contains(b.String(), ".env") || (machine && !json.Valid(b.Bytes())) {
			t.Fatal("invalid or unredacted report")
		}
	}
}
