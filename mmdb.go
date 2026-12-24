package main

// mmdb.go — minimal MaxMind DB reader (v2 format), pure Go with no dependencies.
// record_size=24|28|32, IPv4 and IPv6 lookups.
// Enough for GeoLite2-Country and GeoLite2-ASN.

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
)

// ─────────────────────────────────────────────────────────────────────────────
// Public types
// ─────────────────────────────────────────────────────────────────────────────

// MMDBReader reads a MaxMind DB. The file is the user's, and may be cut short or
// damaged: no number in it is believed without a look at the file's length.
type MMDBReader struct {
	data       []byte
	nodeCount  int
	recordSize int // 24, 28 or 32 bits
	treeSize   int // bytes
	ipVersion  int
	ipv4Start  int // start node for IPv4 (cached)
}

// MMDBRecord is the result of a lookup.
type MMDBRecord = map[string]interface{}

// ─────────────────────────────────────────────────────────────────────────────
// Open
// ─────────────────────────────────────────────────────────────────────────────

var metadataMarker = []byte("\xab\xcd\xefMaxMind.com")

// OpenMMDB opens an MMDB file and parses its metadata.
func OpenMMDB(path string) (*MMDBReader, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("mmdb: read %s: %w", path, err)
	}
	return ReadMMDB(raw)
}

// ReadMMDB is OpenMMDB for a file read already.
func ReadMMDB(raw []byte) (*MMDBReader, error) {
	marker := bytes.LastIndex(raw, metadataMarker)
	if marker < 0 {
		return nil, errors.New("mmdb: metadata marker not found")
	}
	start := marker + len(metadataMarker)
	d := mmdbDecoder{data: raw, section: start, left: mmdbMaxValues} // pointers in the metadata count from its start
	meta, _, err := d.value(start)
	if err != nil {
		return nil, fmt.Errorf("mmdb: decode metadata: %w", err)
	}
	m, ok := meta.(map[string]interface{})
	if !ok {
		return nil, errors.New("mmdb: metadata is not a map")
	}
	number := func(key string) uint64 { n, _ := m[key].(uint64); return n }

	r := &MMDBReader{data: raw, recordSize: int(number("record_size")), ipVersion: int(number("ip_version"))}
	if r.recordSize != 24 && r.recordSize != 28 && r.recordSize != 32 {
		return nil, fmt.Errorf("mmdb: unsupported record_size %d", r.recordSize)
	}
	nodeBytes := uint64(r.recordSize / 4)
	if nodes := number("node_count"); nodes > uint64(marker)/nodeBytes {
		return nil, fmt.Errorf("mmdb: the file is shorter than its %d nodes", nodes)
	} else {
		r.nodeCount, r.treeSize = int(nodes), int(nodes*nodeBytes)
	}
	// For IPv6 DBs: find the IPv4 start node (walk 96 zero bits)
	if r.ipVersion == 6 {
		for range 96 {
			if r.ipv4Start >= r.nodeCount {
				break // all of IPv4 has one answer
			}
			r.ipv4Start, _ = r.node(r.ipv4Start)
		}
	}
	return r, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Lookup
// ─────────────────────────────────────────────────────────────────────────────

// Lookup looks up an address, IPv4 or IPv6, and returns the record or nil.
func (r *MMDBReader) Lookup(ip netip.Addr) MMDBRecord {
	node := 0 // an IPv6 address starts at the root
	if ip.Is4() {
		node = r.ipv4Start
	} else if r.ipVersion != 6 {
		return nil
	}
	for _, octet := range ip.AsSlice() {
		for bit := 7; bit >= 0 && node < r.nodeCount; bit-- {
			left, right := r.node(node)
			node = left
			if octet>>bit&1 == 1 {
				node = right
			}
		}
	}
	if node <= r.nodeCount {
		return nil // no data (or still in the tree, which a whole file never has)
	}
	d := mmdbDecoder{data: r.data, section: r.treeSize + 16, left: mmdbMaxValues}
	val, _, err := d.value(r.treeSize + node - r.nodeCount)
	if err != nil {
		return nil
	}
	m, _ := val.(map[string]interface{})
	return m
}

// node reads the two records of a tree node (n < nodeCount: inside the file).
func (r *MMDBReader) node(n int) (left, right int) {
	size := r.recordSize / 4
	d := r.data[n*size : (n+1)*size]
	switch r.recordSize {
	case 24:
		return bigEndian(d[:3]), bigEndian(d[3:])
	case 28:
		return int(d[3]>>4)<<24 | bigEndian(d[:3]), int(d[3]&0x0f)<<24 | bigEndian(d[4:])
	}
	return bigEndian(d[:4]), bigEndian(d[4:])
}

func bigEndian(b []byte) int {
	n := 0
	for _, x := range b {
		n = n<<8 | int(x)
	}
	return n
}

// ─────────────────────────────────────────────────────────────────────────────
// Data section decoder
// ─────────────────────────────────────────────────────────────────────────────

// MMDB data types
const (
	mmdbPointer = 1
	mmdbString  = 2
	mmdbUint16  = 5
	mmdbUint32  = 6
	mmdbMap     = 7
	mmdbInt32   = 8
	mmdbUint64  = 9
	mmdbArray   = 11
	mmdbBoolean = 14
)

// mmdbMaxValues is how many values one record may be made of: a real one has a
// few hundred. Pointers that go round in a circle end here, too.
const mmdbMaxValues = 10000

var errMMDBDamaged = errors.New("mmdb: the file is damaged")

type mmdbDecoder struct {
	data    []byte
	section int // what the pointers count from
	left    int
}

// next are n bytes at pos, and the position after them.
func (d *mmdbDecoder) next(pos, n int) ([]byte, int, error) {
	if pos < 0 || n < 0 || pos > len(d.data) || n > len(d.data)-pos {
		return nil, pos, errMMDBDamaged
	}
	return d.data[pos : pos+n], pos + n, nil
}

// value decodes the value at pos and returns the position after it. The types
// the country and ASN databases do not use come back as nil.
func (d *mmdbDecoder) value(pos int) (interface{}, int, error) {
	if d.left--; d.left < 0 {
		return nil, pos, errMMDBDamaged
	}
	b, pos, err := d.next(pos, 1)
	if err != nil {
		return nil, pos, err
	}
	kind, size := int(b[0]>>5), int(b[0]&0x1f)
	if kind == 0 { // an extended type is in the next byte
		if b, pos, err = d.next(pos, 1); err != nil {
			return nil, pos, err
		}
		kind = int(b[0]) + 7
	}
	if kind == mmdbPointer {
		n := size>>3 + 1
		if b, pos, err = d.next(pos, n); err != nil {
			return nil, pos, err
		}
		to := bigEndian(b)
		if n < 4 {
			to += (size & 7) << (8 * n)
		}
		to += []int{0, 2048, 526336, 0}[n-1]
		val, _, err := d.value(d.section + to)
		return val, pos, err
	}
	if size >= 29 {
		n := size - 28
		if b, pos, err = d.next(pos, n); err != nil {
			return nil, pos, err
		}
		size = bigEndian(b) + []int{29, 285, 65821}[n-1]
	}

	switch kind {
	case mmdbMap:
		m := map[string]interface{}{}
		for range size {
			var key, val interface{}
			if key, pos, err = d.value(pos); err != nil {
				return nil, pos, err
			}
			if val, pos, err = d.value(pos); err != nil {
				return nil, pos, err
			}
			if k, ok := key.(string); ok {
				m[k] = val
			}
		}
		return m, pos, nil
	case mmdbArray:
		var arr []interface{}
		for range size {
			var val interface{}
			if val, pos, err = d.value(pos); err != nil {
				return nil, pos, err
			}
			arr = append(arr, val)
		}
		return arr, pos, nil
	case mmdbBoolean:
		return size != 0, pos, nil
	}

	if b, pos, err = d.next(pos, size); err != nil {
		return nil, pos, err
	}
	switch kind {
	case mmdbString:
		return string(b), pos, nil
	case mmdbUint16, mmdbUint32, mmdbUint64, mmdbInt32:
		n := uint64(0)
		for _, x := range b {
			n = n<<8 | uint64(x)
		}
		return n, pos, nil
	}
	return nil, pos, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

// mmdbGetStr extracts a string from a nested map by a chain of keys.
// Example: mmdbGetStr(record, "country", "iso_code") -> "US"
func mmdbGetStr(m MMDBRecord, keys ...string) string {
	var cur interface{} = m
	for _, k := range keys {
		mm, ok := cur.(map[string]interface{})
		if !ok {
			return ""
		}
		cur = mm[k]
	}
	if s, ok := cur.(string); ok {
		return s
	}
	return ""
}

// mmdbGetUint64 extracts a uint64 from a nested map by a chain of keys.
func mmdbGetUint64(m MMDBRecord, keys ...string) uint64 {
	var cur interface{} = m
	for _, k := range keys {
		mm, ok := cur.(map[string]interface{})
		if !ok {
			return 0
		}
		cur = mm[k]
	}
	if n, ok := cur.(uint64); ok {
		return n
	}
	return 0
}
