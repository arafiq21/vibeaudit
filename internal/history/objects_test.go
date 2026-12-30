package history

import "testing"

func TestDelta(t *testing.T) {
	out, e := delta([]byte("abcd"), []byte{4, 4, 0x90, 3, 1, 'e'})
	if e != nil || string(out) != "abce" {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{nil, {4, 1, 0}, {4, 4, 0x90, 9}, {4, 3, 3, 1}} {
		if _, e = delta([]byte("abcd"), bad); e == nil {
			t.Fatal("accepted invalid delta")
		}
	}
}
