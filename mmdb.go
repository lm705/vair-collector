package main

// mmdb.go — minimal MaxMind DB reader (v2 format), pure Go with no dependencies.
// record_size=24|28|32, IPv4 and IPv6 lookups.
// Enough for GeoLite2-Country and GeoLite2-ASN.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
)

// ─────────────────────────────────────────────────────────────────────────────
// Public types
// ─────────────────────────────────────────────────────────────────────────────

// MMDBReader reads MaxMind DB files.
type MMDBReader struct {
	data             []byte
	nodeCount        uint32
	recordSize       uint32 // 24, 28 or 32
	nodeByteSize     uint32 // recordSize / 4
	treeSize         uint32 // nodeCount * nodeByteSize
	dataSectionStart uint32 // treeSize + 16
	ipVersion        uint32
	ipv4Start        uint32 // start node for IPv4 (cached)
}

// MMDBRecord is the result of a lookup.
type MMDBRecord = map[string]interface{}

// ─────────────────────────────────────────────────────────────────────────────
// Open / close
// ─────────────────────────────────────────────────────────────────────────────

var metadataMarker = []byte("\xab\xcd\xefMaxMind.com")

// OpenMMDB opens an MMDB file and parses its metadata.
func OpenMMDB(path string) (*MMDBReader, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("mmdb: read %s: %w", path, err)
	}
	if len(raw) < 100 {
		return nil, errors.New("mmdb: file too small")
	}

	// Find the metadata marker (searching from the end)
	markerPos := -1
	for i := len(raw) - len(metadataMarker); i >= 0; i-- {
		match := true
		for j := 0; j < len(metadataMarker); j++ {
			if raw[i+j] != metadataMarker[j] {
				match = false
				break
			}
		}
		if match {
			markerPos = i
			break
		}
	}
	if markerPos < 0 {
		return nil, errors.New("mmdb: metadata marker not found")
	}

	r := &MMDBReader{data: raw}

	// Decode metadata (the map after the marker)
	metaOffset := uint32(markerPos + len(metadataMarker))
	meta, _, err := r.decodeData(metaOffset)
	if err != nil {
		return nil, fmt.Errorf("mmdb: decode metadata: %w", err)
	}
	m, ok := meta.(map[string]interface{})
	if !ok {
		return nil, errors.New("mmdb: metadata is not a map")
	}

	r.nodeCount = toUint32(m["node_count"])
	r.recordSize = toUint32(m["record_size"])
	r.ipVersion = toUint32(m["ip_version"])

	if r.recordSize != 24 && r.recordSize != 28 && r.recordSize != 32 {
		return nil, fmt.Errorf("mmdb: unsupported record_size %d", r.recordSize)
	}

	r.nodeByteSize = r.recordSize / 4
	r.treeSize = r.nodeCount * r.nodeByteSize
	r.dataSectionStart = r.treeSize + 16

	// For IPv6 DBs: find the IPv4 start node (walk 96 zero bits)
	if r.ipVersion == 6 {
		node := uint32(0)
		for i := 0; i < 96; i++ {
			left, _, err := r.readNode(node)
			if err != nil {
				return nil, fmt.Errorf("mmdb: find ipv4 start: %w", err)
			}
			node = left
			if node >= r.nodeCount {
				// no IPv4 data, use 0
				node = 0
				break
			}
		}
		r.ipv4Start = node
	}

	return r, nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Lookup
// ─────────────────────────────────────────────────────────────────────────────

// Lookup looks up an address, IPv4 or IPv6, and returns the record or nil.
func (r *MMDBReader) Lookup(ip netip.Addr) MMDBRecord {
	node := uint32(0) // an IPv6 address starts at the root
	if ip.Is4() {
		node = r.ipv4Start
	} else if r.ipVersion != 6 {
		return nil
	}
	for _, octet := range ip.AsSlice() {
		for bit := 7; bit >= 0 && node < r.nodeCount; bit-- {
			left, right, err := r.readNode(node)
			if err != nil {
				return nil
			}
			node = left
			if octet>>bit&1 == 1 {
				node = right
			}
		}
	}

	if node == r.nodeCount {
		return nil // no data
	}
	if node <= r.nodeCount {
		return nil // still in the tree — error
	}

	dataOffset := r.dataSectionStart + (node - r.nodeCount) - 16
	val, _, err := r.decodeData(dataOffset)
	if err != nil {
		return nil
	}
	if m, ok := val.(map[string]interface{}); ok {
		return m
	}
	return nil
}

// ─────────────────────────────────────────────────────────────────────────────
// Reading tree nodes
// ─────────────────────────────────────────────────────────────────────────────

func (r *MMDBReader) readNode(nodeNum uint32) (left, right uint32, err error) {
	offset := nodeNum * r.nodeByteSize
	end := offset + r.nodeByteSize
	if int(end) > len(r.data) {
		return 0, 0, fmt.Errorf("mmdb: node %d out of bounds", nodeNum)
	}
	d := r.data[offset:end]

	switch r.recordSize {
	case 24:
		left = uint32(d[0])<<16 | uint32(d[1])<<8 | uint32(d[2])
		right = uint32(d[3])<<16 | uint32(d[4])<<8 | uint32(d[5])
	case 28:
		left = uint32(d[0])<<16 | uint32(d[1])<<8 | uint32(d[2])
		left |= (uint32(d[3]) >> 4) << 24
		right = uint32(d[4])<<16 | uint32(d[5])<<8 | uint32(d[6])
		right |= (uint32(d[3]) & 0x0f) << 24
	case 32:
		left = binary.BigEndian.Uint32(d[0:4])
		right = binary.BigEndian.Uint32(d[4:8])
	}
	return
}

// ─────────────────────────────────────────────────────────────────────────────
// Data section decoder
// ─────────────────────────────────────────────────────────────────────────────

// MMDB data types
const (
	mmdbPointer = 1
	mmdbString  = 2
	mmdbDouble  = 3
	mmdbBytes   = 4
	mmdbUint16  = 5
	mmdbUint32  = 6
	mmdbMap     = 7
	mmdbInt32   = 8
	mmdbUint64  = 9
	mmdbUint128 = 10
	mmdbArray   = 11
	mmdbBoolean = 14
	mmdbFloat   = 15
)

func (r *MMDBReader) decodeData(offset uint32) (interface{}, uint32, error) {
	if int(offset) >= len(r.data) {
		return nil, offset, fmt.Errorf("mmdb: decode offset %d out of bounds (len=%d)", offset, len(r.data))
	}

	ctrl := r.data[offset]
	dtype := uint32(ctrl >> 5)
	size := uint32(ctrl & 0x1f)
	offset++

	// Extended type
	if dtype == 0 {
		if int(offset) >= len(r.data) {
			return nil, offset, errors.New("mmdb: unexpected EOF in extended type")
		}
		dtype = uint32(r.data[offset]) + 7
		offset++
	}

	// Pointer
	if dtype == mmdbPointer {
		ptrSize := (size >> 3) & 3
		ptrVal := size & 7
		switch ptrSize {
		case 0:
			ptr := (ptrVal << 8) | uint32(r.data[offset])
			offset++
			val, _, err := r.decodeData(r.dataSectionStart + ptr)
			return val, offset, err
		case 1:
			ptr := (ptrVal << 16) | uint32(r.data[offset])<<8 | uint32(r.data[offset+1]) + 2048
			offset += 2
			val, _, err := r.decodeData(r.dataSectionStart + ptr)
			return val, offset, err
		case 2:
			ptr := (ptrVal << 24) | uint32(r.data[offset])<<16 | uint32(r.data[offset+1])<<8 | uint32(r.data[offset+2]) + 526336
			offset += 3
			val, _, err := r.decodeData(r.dataSectionStart + ptr)
			return val, offset, err
		case 3:
			ptr := uint32(r.data[offset])<<24 | uint32(r.data[offset+1])<<16 | uint32(r.data[offset+2])<<8 | uint32(r.data[offset+3])
			offset += 4
			val, _, err := r.decodeData(r.dataSectionStart + ptr)
			return val, offset, err
		}
	}

	// Decode size for non-pointer types
	if size == 29 {
		size = 29 + uint32(r.data[offset])
		offset++
	} else if size == 30 {
		size = 285 + uint32(r.data[offset])<<8 + uint32(r.data[offset+1])
		offset += 2
	} else if size == 31 {
		size = 65821 + uint32(r.data[offset])<<16 + uint32(r.data[offset+1])<<8 + uint32(r.data[offset+2])
		offset += 3
	}

	switch dtype {
	case mmdbString:
		end := offset + size
		if int(end) > len(r.data) {
			return nil, end, errors.New("mmdb: string out of bounds")
		}
		return string(r.data[offset:end]), end, nil

	case mmdbUint16, mmdbUint32, mmdbUint64:
		val := uint64(0)
		for i := uint32(0); i < size; i++ {
			val = (val << 8) | uint64(r.data[offset+i])
		}
		return val, offset + size, nil

	case mmdbInt32:
		val := int32(0)
		for i := uint32(0); i < size; i++ {
			val = (val << 8) | int32(r.data[offset+i])
		}
		return val, offset + size, nil

	case mmdbMap:
		m := make(map[string]interface{}, size)
		pos := offset
		for i := uint32(0); i < size; i++ {
			var key, val interface{}
			var err error
			key, pos, err = r.decodeData(pos)
			if err != nil {
				return nil, pos, err
			}
			val, pos, err = r.decodeData(pos)
			if err != nil {
				return nil, pos, err
			}
			if k, ok := key.(string); ok {
				m[k] = val
			}
		}
		return m, pos, nil

	case mmdbArray:
		arr := make([]interface{}, size)
		pos := offset
		for i := uint32(0); i < size; i++ {
			var val interface{}
			var err error
			val, pos, err = r.decodeData(pos)
			if err != nil {
				return nil, pos, err
			}
			arr[i] = val
		}
		return arr, pos, nil

	case mmdbBoolean:
		return size != 0, offset, nil

	case mmdbDouble:
		// 8 bytes IEEE 754
		return nil, offset + size, nil // not needed for our purposes

	case mmdbFloat:
		// 4 bytes IEEE 754
		return nil, offset + size, nil

	case mmdbBytes, mmdbUint128:
		return r.data[offset : offset+size], offset + size, nil

	default:
		// Skip unknown types
		return nil, offset + size, nil
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

func toUint32(v interface{}) uint32 {
	switch n := v.(type) {
	case uint64:
		return uint32(n)
	case int32:
		return uint32(n)
	case int:
		return uint32(n)
	case float64:
		return uint32(n)
	}
	return 0
}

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
