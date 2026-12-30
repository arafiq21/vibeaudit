package report

import (
	"encoding/json"
	"github.com/arafiq21/vibeaudit/internal/scanner"
	"io"
	"net/url"
)

type object = map[string]any

func SARIF(w io.Writer, r scanner.Result) error {
	results := []object{}
	for _, f := range r.Findings {
		level := "warning"
		if f.Severity == "HIGH" || f.Severity == "CRITICAL" {
			level = "error"
		}
		msg := f.Detail + " " + f.Fix
		item := object{"ruleId": f.ID, "level": level}
		if f.Commit != "" {
			msg += " Historical file " + f.Path + " at " + f.Commit
		} else {
			u := url.URL{Path: f.Path}
			item["locations"] = []object{{"physicalLocation": object{"artifactLocation": object{"uri": u.String()}, "region": object{"startLine": f.Line}}}}
		}
		item["message"] = object{"text": msg}
		results = append(results, item)
	}
	invocation := object{"executionSuccessful": r.Error == ""}
	if r.Error != "" {
		invocation["toolExecutionNotifications"] = []object{{"level": "error", "message": object{"text": r.Error}}}
	}
	run := object{"tool": object{"driver": object{"name": "VibeAudit"}}, "results": results, "invocations": []object{invocation}}
	return json.NewEncoder(w).Encode(object{"version": "2.1.0", "runs": []object{run}})
}
