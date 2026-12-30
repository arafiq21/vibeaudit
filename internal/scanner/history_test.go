package scanner

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestHistory(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("Git creates the test fixture")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("%v %s", e, out)
		}
	}
	git("init", "-q")
	git("config", "user.email", "test@example.invalid")
	git("config", "user.name", "Test")
	for _, line := range []string{"sk_live_" + strings.Repeat("X", 32), "removed", "clean"} {
		if err := os.WriteFile(dir+"/data.txt", []byte(strings.Repeat("ordinary text\n", 1000)+line), 0600); err != nil {
			t.Fatal(err)
		}
		git("add", ".")
		git("commit", "-qm", "fixture")
	}
	for _, packed := range []bool{false, true} {
		if packed {
			git("gc", "--aggressive")
		}
		r := Scan(context.Background(), dir, Options{History: 3})
		if r.Error != "" || r.Coverage.Commits != 3 || len(r.Findings) != 1 || len(r.Findings[0].Commit) != 40 || r.Findings[0].Line != 1001 {
			t.Fatalf("packed %t: %+v", packed, r)
		}
		if r = Scan(context.Background(), dir, Options{History: 2}); r.Error != "" || len(r.Findings) != 0 {
			t.Fatal(r)
		}
	}
}
