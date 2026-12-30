// Package history reads local SHA-1 Git repositories without executing hooks or commands.
package history

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var invalid = errors.New("unsupported, missing or malformed Git data")

const maxObject = 16 << 20

type location struct {
	file   string
	offset int64
}
type store struct {
	dir    string
	packs  map[string]location
	budget int64
}

var be = binary.BigEndian

func read(path string, n int) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > int64(n) {
		return nil, invalid
	}
	return os.ReadFile(path)
}

// Index v2 stores sorted names, CRCs, 32-bit offsets and optional large offsets.
func (s *store) index(path string) error {
	b, e := read(path, 32<<20)
	if e != nil || len(b) < 1072 || string(b[:8]) != "\xfftOc\x00\x00\x00\x02" {
		return invalid
	}
	n := int(be.Uint32(b[1028:]))
	if n > 1000000-len(s.packs) || n < 0 || len(b) < 1072+28*n {
		return invalid
	}
	b = b[1032 : len(b)-40]
	for i := 0; i < n; i++ {
		off := int64(be.Uint32(b[24*n+4*i:]))
		if off >= 1<<31 {
			p := int64(28*n) + 8*(off-(1<<31))
			if p+8 > int64(len(b)) {
				return invalid
			}
			off = int64(be.Uint64(b[p:]))
		}
		if off < 12 {
			return invalid
		}
		s.packs[hex.EncodeToString(b[20*i:20*i+20])] = location{strings.TrimSuffix(path, ".idx") + ".pack", off}
	}
	return nil
}

func (s *store) inflate(r io.Reader) ([]byte, error) {
	z, e := zlib.NewReader(r)
	if e != nil {
		return nil, e
	}
	defer z.Close()
	b, e := io.ReadAll(io.LimitReader(z, maxObject+1))
	s.budget -= int64(len(b))
	if e != nil || len(b) > maxObject || s.budget < 0 {
		return nil, invalid
	}
	return b, nil
}

func (s *store) get(id string, depth int) (string, []byte, error) {
	raw, e := hex.DecodeString(id)
	if e != nil || len(raw) != 20 || depth > 64 {
		return "", nil, invalid
	}
	var k string
	var b []byte
	if loc, ok := s.packs[id]; ok {
		k, b, e = s.unpack(loc, depth)
	} else {
		var f *os.File
		f, e = os.Open(filepath.Join(s.dir, "objects", id[:2], id[2:]))
		if e != nil {
			return "", nil, e
		}
		defer f.Close()
		b, e = s.inflate(f)
		head, body, ok := bytes.Cut(b, []byte{0})
		if !ok {
			return "", nil, invalid
		}
		k, _, _ = strings.Cut(string(head), " ")
		b = body
	}
	if e != nil {
		return "", nil, e
	}
	h := sha1.New()
	fmt.Fprintf(h, "%s %d\x00", k, len(b))
	h.Write(b)
	if !bytes.Equal(h.Sum(nil), raw) {
		return "", nil, invalid
	}
	return k, b, nil
}

func (s *store) unpack(loc location, depth int) (string, []byte, error) {
	if depth > 64 {
		return "", nil, invalid
	}
	f, e := os.Open(loc.file)
	if e != nil {
		return "", nil, e
	}
	defer f.Close()
	var head [64]byte
	n, _ := f.ReadAt(head[:], loc.offset)
	if n < 1 {
		return "", nil, invalid
	}
	typ := (head[0] >> 4) & 7
	p := 1
	for head[p-1]&128 != 0 {
		if p >= n || p > 10 {
			return "", nil, invalid
		}
		p++
	}
	var base location
	var ref string
	switch typ {
	case 6:
		if p >= n {
			return "", nil, invalid
		}
		d := int64(head[p] & 127)
		p++
		for head[p-1]&128 != 0 {
			if p >= n || d > 1<<54 {
				return "", nil, invalid
			}
			d = (d+1)*128 + int64(head[p]&127)
			p++
		}
		if d == 0 || d > loc.offset-12 {
			return "", nil, invalid
		}
		base = location{loc.file, loc.offset - d}
	case 7:
		if p+20 > n {
			return "", nil, invalid
		}
		ref = hex.EncodeToString(head[p : p+20])
		p += 20
	case 1, 2, 3, 4:
	default:
		return "", nil, invalid
	}
	data, e := s.inflate(io.NewSectionReader(f, loc.offset+int64(p), maxObject+65536))
	if e != nil {
		return "", nil, e
	}
	if typ <= 4 {
		return [...]string{"", "commit", "tree", "blob", "tag"}[typ], data, nil
	}
	var kind string
	var src []byte
	if typ == 6 {
		kind, src, e = s.unpack(base, depth+1)
	} else {
		kind, src, e = s.get(ref, depth+1)
	}
	if e != nil {
		return "", nil, e
	}
	b, e := delta(src, data)
	s.budget -= int64(len(b))
	if s.budget < 0 {
		return "", nil, invalid
	}
	return kind, b, e
}

func delta(src, patch []byte) ([]byte, error) {
	r := bytes.NewReader(patch)
	n, e := binary.ReadUvarint(r)
	if e != nil || n != uint64(len(src)) {
		return nil, invalid
	}
	size, e := binary.ReadUvarint(r)
	if e != nil || size > maxObject {
		return nil, invalid
	}
	out := make([]byte, 0, int(size))
	for r.Len() > 0 {
		op, _ := r.ReadByte()
		if op == 0 {
			return nil, invalid
		}
		if op < 128 {
			if int(op) > r.Len() {
				return nil, invalid
			}
			start := len(patch) - r.Len()
			out = append(out, patch[start:start+int(op)]...)
			r.Seek(int64(op), io.SeekCurrent)
		} else {
			var v uint64
			for i := 0; i < 7; i++ {
				if op&(1<<i) != 0 {
					b, e := r.ReadByte()
					if e != nil {
						return nil, invalid
					}
					v |= uint64(b) << (8 * i)
				}
			}
			off, count := v&0xffffffff, v>>32
			if count == 0 {
				count = 65536
			}
			if off+count > uint64(len(src)) {
				return nil, invalid
			}
			out = append(out, src[off:off+count]...)
		}
		if uint64(len(out)) > size {
			return nil, invalid
		}
	}
	if uint64(len(out)) != size {
		return nil, invalid
	}
	return out, nil
}
