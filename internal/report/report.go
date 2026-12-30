package report

import (
	"encoding/json"
	"fmt"
	"github.com/arafiq21/vibeaudit/internal/scanner"
	"io"
	"strings"
)

func Write(w io.Writer, r scanner.Result, machine, color bool) error {
	if machine {
		return json.NewEncoder(w).Encode(r)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "VibeAudit  %q", r.Target)
	if r.Status != 0 {
		fmt.Fprintf(&b, "  HTTP %d", r.Status)
	}
	b.WriteString("\n")
	title := "Response policy"
	if c := r.Coverage; c != nil {
		title = "Repository"
		fmt.Fprintf(&b, "%d files checked, %d entries excluded\n", c.Files, c.Excluded)
		if c.Commits > 0 {
			fmt.Fprintf(&b, "%d commits, %d historical file versions\n", c.Commits, c.Versions)
		}
		if c.Suppressed > 0 {
			fmt.Fprintf(&b, "%d suppressed\n", c.Suppressed)
		}
	}
	colors := map[string]string{"PASS": "32", "MEDIUM": "33", "HIGH": "31", "CRITICAL": "1;31"}
	for _, f := range r.Findings {
		if f.Commit != "" {
			fmt.Fprintf(&b, "commit %s ", f.Commit)
		}
		if f.Path != "" {
			fmt.Fprintf(&b, "%q:%d\n", f.Path, f.Line)
		}
		label := fmt.Sprintf("%-8s", f.Severity)
		if color {
			label = "\033[" + colors[f.Severity] + "m" + label + "\033[0m"
		}
		fmt.Fprintf(&b, "%s  %-23s %s\n", label, f.ID, f.Detail)
		if f.Fix != "" {
			fmt.Fprintf(&b, "          → %s\n", f.Fix)
		}
	}
	if r.Score != nil {
		fmt.Fprintf(&b, "%s score  %d/100\n", title, *r.Score)
	} else {
		fmt.Fprintf(&b, "Incomplete scan — %s\n", r.Error)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
