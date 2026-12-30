package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"github.com/arafiq21/vibeaudit/internal/history"
	"github.com/arafiq21/vibeaudit/internal/rules"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type Coverage struct {
	Commits    int `json:"commits,omitempty"`
	Versions   int `json:"versions,omitempty"`
	Suppressed int `json:"suppressed,omitempty"`
	Files      int `json:"files"`
	Excluded   int `json:"excluded"`
}

const fileLimit = 2 << 20

var limit = errors.New("scan limit reached")

func Repository(ctx context.Context, root string) Result {
	return Scan(ctx, root, Options{})
}

type Options struct {
	History int
	Ignore  []struct{ ID, Path, Reason string }
}

func Scan(ctx context.Context, root string, opt Options) Result {
	c := &Coverage{}
	r := Result{Target: "local directory", Coverage: c, Findings: []rules.Finding{}}
	root = filepath.Clean(root)
	info, e := os.Lstat(root)
	if e != nil || !info.IsDir() {
		r.Error = "Expected a readable directory or HTTP(S) URL"
		return r
	}
	seen := map[string]bool{}
	inspect := func(commit, rel string, data []byte) error {
		if commit != "" {
			if len(data) > fileLimit || bytes.IndexByte(data, 0) >= 0 {
				c.Excluded++
				return nil
			}
			c.Versions++
		}
		if len(rules.Secrets(rel)) > 0 {
			rel = "[redacted path]"
		}
		add := func(hit rules.Finding) error {
			for _, ex := range opt.Ignore {
				if ex.ID == hit.ID && ex.Path == rel && strings.TrimSpace(ex.Reason) != "" {
					c.Suppressed++
					return nil
				}
			}
			hit.Path = rel
			hit.Commit = commit
			r.Findings = append(r.Findings, hit)
			if len(r.Findings) >= 1000 {
				return limit
			}
			return nil
		}
		if commit == "" {
			for _, hit := range rules.Source(rel, data) {
				if err := add(hit); err != nil {
					return err
				}
			}
		}
		for n := 1; len(data) > 0; n++ {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var line []byte
			line, data, _ = bytes.Cut(data, []byte{'\n'})
			for _, hit := range rules.Secrets(string(line)) {
				hash := sha256.Sum256(line)
				key := rel + "\x00" + hit.ID + "\x00" + string(hash[:])
				if commit != "" && seen[key] {
					continue
				}
				seen[key] = true
				hit.Line = n
				if err := add(hit); err != nil {
					return err
				}
			}
		}
		return nil
	}
	remaining := int64(256 << 20)
	e = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if path != root {
				switch d.Name() {
				case ".git", "node_modules", ".next", "dist", "build", "vendor", "coverage":
					c.Excluded++
					return fs.SkipDir
				}
			}
			return nil
		}
		if !d.Type().IsRegular() {
			c.Excluded++
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > fileLimit {
			c.Excluded++
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, fileLimit+1))
		if err != nil {
			return err
		}
		remaining -= int64(len(data))
		if remaining < 0 || len(data) > fileLimit {
			return limit
		}
		if bytes.IndexByte(data, 0) >= 0 {
			c.Excluded++
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		c.Files++
		return inspect("", filepath.ToSlash(rel), data)
	})
	if e == nil && opt.History > 0 {
		c.Commits, e = history.Walk(ctx, root, opt.History, inspect)
		if e != nil && e != limit {
			r.Error = "Incomplete Git history. Use a full SHA-1 checkout at its root and check object limits."
			return r
		}
	}
	switch {
	case e == limit:
		r.Error = "Reached byte or finding limit"
	case e != nil:
		r.Error = "Scan interrupted or file inaccessible"
	case c.Files+c.Versions == 0:
		r.Error = "No eligible text files"
	default:
		r.grade()
	}
	return r
}
