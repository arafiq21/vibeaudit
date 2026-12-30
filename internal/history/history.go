package history

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

func (s *store) head() (string, error) {
	b, e := read(filepath.Join(s.dir, "HEAD"), 4096)
	if e != nil {
		return "", e
	}
	v := strings.TrimSpace(string(b))
	ref, ok := strings.CutPrefix(v, "ref: ")
	if !ok {
		return v, nil
	}
	if !strings.HasPrefix(ref, "refs/") || !filepath.IsLocal(ref) {
		return "", invalid
	}
	if b, e = read(filepath.Join(s.dir, ref), 4096); e == nil {
		return strings.TrimSpace(string(b)), nil
	}
	b, e = read(filepath.Join(s.dir, "packed-refs"), 8<<20)
	if e != nil {
		return "", e
	}
	for _, line := range strings.Split(string(b), "\n") {
		if id, name, _ := strings.Cut(line, " "); name == ref {
			return id, nil
		}
	}
	return "", invalid
}

type Visitor func(commit, path string, data []byte) error

// Walk visits each distinct path and blob once, newest first along the first parent.
func Walk(ctx context.Context, root string, count int, visit Visitor) (int, error) {
	s := store{filepath.Join(root, ".git"), make(map[string]location), 512 << 20}
	id, e := s.head()
	if e != nil {
		return 0, e
	}
	folder := filepath.Join(s.dir, "objects", "pack")
	entries, e := os.ReadDir(folder)
	if e != nil && !os.IsNotExist(e) {
		return 0, e
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".idx") {
			if e = s.index(filepath.Join(folder, entry.Name())); e != nil {
				return 0, e
			}
		}
	}
	seen := map[string]bool{}
	done := 0
	for ; done < count && id != ""; done++ {
		if ctx.Err() != nil {
			return done, ctx.Err()
		}
		k, b, e := s.get(id, 0)
		if e != nil || k != "commit" {
			return done, invalid
		}
		head, _, _ := bytes.Cut(b, []byte("\n\n"))
		treeLine, rest, _ := bytes.Cut(head, []byte("\n"))
		tree, ok := strings.CutPrefix(string(treeLine), "tree ")
		if !ok {
			return done, invalid
		}
		if e = s.tree(ctx, id, tree, "", seen, visit, 0); e != nil {
			return done, e
		}
		parent, _, _ := bytes.Cut(rest, []byte("\n"))
		id, _ = strings.CutPrefix(string(parent), "parent ")
		if !bytes.HasPrefix(parent, []byte("parent ")) {
			id = ""
		}
	}
	return done, nil
}

func (s *store) tree(ctx context.Context, commit, id, prefix string, seen map[string]bool, visit Visitor, depth int) error {
	if depth > 64 || len(prefix) > 4096 {
		return invalid
	}
	key := prefix + id
	if seen[key] {
		return nil
	}
	seen[key] = true
	k, b, e := s.get(id, 0)
	if e != nil || k != "tree" {
		return invalid
	}
	for len(b) > 0 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		meta, next, ok := bytes.Cut(b, []byte{0})
		mode, name, split := strings.Cut(string(meta), " ")
		if !ok || !split || len(next) < 20 || name == "" || strings.Contains(name, "/") || name == ".." || name == "." || len(name) > 255 || len(seen) > 200000 {
			return invalid
		}
		oid := hex.EncodeToString(next[:20])
		b = next[20:]
		path := prefix + name
		switch mode {
		case "40000", "040000":
			if e = s.tree(ctx, commit, oid, path+"/", seen, visit, depth+1); e != nil {
				return e
			}
		case "100644", "100755":
			key := path + "\x00" + oid
			if seen[key] {
				continue
			}
			seen[key] = true
			kind, data, e := s.get(oid, 0)
			if e != nil || kind != "blob" {
				return invalid
			}
			if e = visit(commit, path, data); e != nil {
				return e
			}
		case "120000", "160000":
		default:
			return invalid
		}
	}
	return nil
}
