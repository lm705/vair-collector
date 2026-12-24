package main

import (
	"net/netip"
	"testing"
)

// tinyMMDB is a database of one node: 0.0.0.0/1 is in the country XX, the rest
// is not in it.
func tinyMMDB() []byte {
	str := func(s string) []byte { return append([]byte{0x40 | byte(len(s))}, s...) }
	num := func(n byte) []byte { return []byte{0xa1, n} } // uint16, one byte
	cat := func(parts ...[]byte) (out []byte) {
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	tree := []byte{0, 0, 17, 0, 0, 1} // left: the record at 0 of the data; right: nothing
	data := cat([]byte{0xe1}, str("country"), []byte{0xe1}, str("iso_code"), str("XX"))
	meta := cat([]byte{0xe3}, str("node_count"), num(1), str("record_size"), num(24), str("ip_version"), num(4))
	return cat(tree, make([]byte, 16), data, metadataMarker, meta)
}

func TestMMDB(t *testing.T) {
	db, err := ReadMMDB(tinyMMDB())
	if err != nil {
		t.Fatal(err)
	}
	if got := mmdbGetStr(db.Lookup(netip.MustParseAddr("1.2.3.4")), "country", "iso_code"); got != "XX" {
		t.Errorf("1.2.3.4: %q", got)
	}
	if got := db.Lookup(netip.MustParseAddr("200.2.3.4")); got != nil {
		t.Errorf("200.2.3.4: %v", got)
	}
}

// A damaged file is an error or no answer, and never a crash.
func TestDamagedMMDB(t *testing.T) {
	whole := tinyMMDB()
	try := func(b []byte) {
		if db, err := ReadMMDB(b); err == nil {
			db.Lookup(netip.MustParseAddr("1.2.3.4"))
			db.Lookup(netip.MustParseAddr("200.2.3.4"))
			db.Lookup(netip.MustParseAddr("2001:db8::1"))
		}
	}
	for i := range whole {
		try(whole[:i])
		for x := range 256 {
			b := append([]byte(nil), whole...)
			b[i] = byte(x)
			try(b)
			if i+1 < len(b) { // sizes and pointers of several bytes
				b[i+1] = 0xff
				try(b)
			}
		}
	}
}
