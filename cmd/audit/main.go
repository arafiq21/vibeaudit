package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/arafiq21/vibeaudit/internal/report"
	"github.com/arafiq21/vibeaudit/internal/scanner"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
)

var version = "0.1.0"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	const usage = "Usage: audit scan [--json|--sarif] [--history=20] [--config=file.json] <url-or-directory>"
	if len(args) == 1 && args[0] == "--help" {
		fmt.Println(usage)
		return 0
	}
	if len(args) == 1 && args[0] == "--version" {
		fmt.Println("VibeAudit", version)
		return 0
	}
	var target, config string
	var opt scanner.Options
	sarif := false
	machine := false
	if len(args) > 0 && args[0] == "scan" {
		for _, a := range args[1:] {
			if a == "--json" {
				machine = true
			} else if a == "--sarif" {
				sarif = true
			} else if strings.HasPrefix(a, "--history=") {
				n, e := strconv.Atoi(strings.TrimPrefix(a, "--history="))
				if e != nil || n < 1 || n > 100 {
					fmt.Fprintln(os.Stderr, "History depth must be 1–100")
					return 2
				}
				opt.History = n
			} else if strings.HasPrefix(a, "--config=") && len(a) > 9 {
				config = a[9:]
			} else if strings.HasPrefix(a, "-") {
				fmt.Fprintln(os.Stderr, usage)
				return 2
			} else if target == "" {
				target = a
			} else {
				target = ""
				break
			}
		}
	}
	if target == "" || machine && sarif {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var r scanner.Result
	if strings.HasPrefix(strings.ToLower(target), "https://") || strings.HasPrefix(strings.ToLower(target), "http://") {
		if opt.History != 0 || sarif || config != "" {
			fmt.Fprintln(os.Stderr, "History, SARIF and config require a directory")
			return 2
		}
		r = scanner.Live(ctx, target)
	} else {
		if config != "" {
			f, err := os.Open(config)
			if err != nil {
				fmt.Fprintln(os.Stderr, "Cannot open config")
				return 2
			}
			defer f.Close()
			dec := json.NewDecoder(f)
			dec.DisallowUnknownFields()
			cfg := struct {
				Ignore []struct{ ID, Path, Reason string }
			}{}
			if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || cfg.Ignore == nil {
				fmt.Fprintln(os.Stderr, "Invalid ignore config")
				return 2
			}
			for _, ex := range cfg.Ignore {
				if ex.ID == "" || ex.Path == "" || strings.TrimSpace(ex.Reason) == "" {
					fmt.Fprintln(os.Stderr, "Ignore entries need id, path and reason")
					return 2
				}
			}
			opt.Ignore = cfg.Ignore
		}
		r = scanner.Scan(ctx, target, opt)
	}
	info, e := os.Stdout.Stat()
	_, plain := os.LookupEnv("NO_COLOR")
	color := e == nil && info.Mode()&os.ModeCharDevice != 0 && !plain && os.Getenv("TERM") != "dumb"
	var err error
	if sarif {
		err = report.SARIF(os.Stdout, r)
	} else {
		err = report.Write(os.Stdout, r, machine, color)
	}
	if err != nil || r.Error != "" {
		return 2
	}
	for _, f := range r.Findings {
		if f.Severity == "HIGH" || f.Severity == "CRITICAL" {
			return 1
		}
	}
	return 0
}
