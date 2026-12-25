package history

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"kudzu/internal/diag"
)

// A block is the records of one flush, encoded column by column (each
// column compresses far better than rows would) and then deflated:
//
//	strings   uvarint count, then each as uvarint length + bytes
//	time      first as varint unix ms, then varint delta-of-delta
//	kind      one byte each
//	series    uvarint id each
//	fields    numFields columns of varint deltas from the series' previous
//	          value in the block (samples only)
//	events    per event: uvarint what, cause, confidence and addr string
//	          index + 1 (0: none), uvarint detail count and indexes; from
//	          version 2, uvarint attr count and key, value indexes each
//
// The frame around it on disk is magic, uvarint-free fixed header:
// "KZB<version>" | uint32 payload length | uint32 CRC-32 (IEEE) of the
// payload. Version 1 blocks (no attrs) still read; new ones are version 2.
const (
	frameMagicV1 = "KZB1"
	frameMagic   = "KZB2"
	frameHeader  = 12
)

// blockVersion is the version a frame's magic names (0: not a frame).
func blockVersion(magic []byte) int {
	switch string(magic) {
	case frameMagicV1:
		return 1
	case frameMagic:
		return 2
	}
	return 0
}

var errCorrupt = errors.New("history: corrupt block")

// encodeBlock encodes recs (time-ordered) with series ids ids, as block
// version (1 drops attrs; only tests write it).
func encodeBlock(recs []Record, ids []uint32, version int) ([]byte, error) {
	var strs []string
	strIdx := map[string]uint64{}
	str := func(s string) uint64 {
		if s == "" {
			return 0
		}
		if i, ok := strIdx[s]; ok {
			return i + 1
		}
		strIdx[s] = uint64(len(strs))
		strs = append(strs, s)
		return uint64(len(strs))
	}
	var ev []byte
	for _, r := range recs {
		if r.Kind != Event {
			continue
		}
		ev = binary.AppendUvarint(ev, str(r.What))
		ev = binary.AppendUvarint(ev, str(r.Cause))
		ev = binary.AppendUvarint(ev, str(r.Confidence))
		ev = binary.AppendUvarint(ev, str(r.Addr))
		ev = binary.AppendUvarint(ev, uint64(len(r.Detail)))
		for _, d := range r.Detail {
			ev = binary.AppendUvarint(ev, str(d))
		}
		if version < 2 {
			continue
		}
		keys := make([]string, 0, len(r.Attrs))
		for k := range r.Attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		ev = binary.AppendUvarint(ev, uint64(len(keys)))
		for _, k := range keys {
			ev = binary.AppendUvarint(ev, str(k))
			ev = binary.AppendUvarint(ev, str(r.Attrs[k]))
		}
	}

	var b []byte
	b = binary.AppendUvarint(b, uint64(len(recs)))
	b = binary.AppendUvarint(b, uint64(len(strs)))
	for _, s := range strs {
		b = binary.AppendUvarint(b, uint64(len(s)))
		b = append(b, s...)
	}
	var prev, prevDelta int64
	for i, r := range recs {
		t := r.Time.UnixMilli()
		switch i {
		case 0:
			b = binary.AppendVarint(b, t)
		default:
			d := t - prev
			b = binary.AppendVarint(b, d-prevDelta)
			prevDelta = d
		}
		prev = t
	}
	for _, r := range recs {
		b = append(b, byte(r.Kind))
	}
	for _, id := range ids {
		b = binary.AppendUvarint(b, uint64(id))
	}
	// Each sample's fields and those of its series' previous sample.
	cur := make([][numFields]int64, len(recs))
	prevOf := make([][numFields]int64, len(recs))
	last := map[uint32][numFields]int64{}
	for i, r := range recs {
		if r.Kind == Sample {
			cur[i], prevOf[i] = r.Stats.fields(), last[ids[i]]
			last[ids[i]] = cur[i]
		}
	}
	for f := 0; f < numFields; f++ {
		for i, r := range recs {
			if r.Kind == Sample {
				b = binary.AppendVarint(b, cur[i][f]-prevOf[i][f])
			}
		}
	}
	b = append(b, ev...)

	var out bytes.Buffer
	w, _ := flate.NewWriter(&out, flate.BestCompression)
	if _, err := w.Write(b); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// reader reads a block's varints, remembering the first error.
type reader struct {
	b   []byte
	err error
}

func (r *reader) uvarint() uint64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.err = errCorrupt
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *reader) varint() int64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Varint(r.b)
	if n <= 0 {
		r.err = errCorrupt
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *reader) bytes(n uint64) []byte {
	if r.err != nil {
		return nil
	}
	if uint64(len(r.b)) < n {
		r.err = errCorrupt
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// decodeBlock decodes a deflated block of the given version into records;
// series resolves their series ids.
func decodeBlock(payload []byte, version int, series func(uint32) Series) ([]Record, error) {
	raw, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(payload)), 64<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errCorrupt, err)
	}
	r := &reader{b: raw}
	n := r.uvarint()
	if n > uint64(len(raw)) {
		return nil, errCorrupt
	}
	ns := r.uvarint()
	if ns > uint64(len(raw)) {
		return nil, errCorrupt
	}
	strs := make([]string, ns)
	for i := range strs {
		strs[i] = string(r.bytes(r.uvarint()))
	}
	str := func(i uint64) string {
		if i == 0 || i > uint64(len(strs)) {
			return ""
		}
		return strs[i-1]
	}
	recs := make([]Record, n)
	var prev, prevDelta int64
	for i := range recs {
		switch i {
		case 0:
			prev = r.varint()
		default:
			prevDelta += r.varint()
			prev += prevDelta
		}
		recs[i].Time = time.UnixMilli(prev).UTC()
	}
	kinds := r.bytes(n)
	ids := make([]uint32, n)
	for i := range recs {
		recs[i].Kind = Kind(kinds[i])
		ids[i] = uint32(r.uvarint())
	}
	if r.err != nil {
		return nil, r.err
	}
	vals := make([][numFields]int64, n)
	last := map[uint32][numFields]int64{}
	for f := 0; f < numFields; f++ {
		for i := range recs {
			if recs[i].Kind != Sample {
				continue
			}
			p := last[ids[i]]
			vals[i][f] = p[f] + r.varint()
			p[f] = vals[i][f]
			last[ids[i]] = p
		}
	}
	for i := range recs {
		recs[i].Series = series(ids[i])
		switch recs[i].Kind {
		case Sample:
			recs[i].Stats = statsOf(vals[i])
		case Event:
			e := &recs[i]
			e.What = str(r.uvarint())
			e.Cause = str(r.uvarint())
			e.Confidence = str(r.uvarint())
			e.Addr = str(r.uvarint())
			nd := r.uvarint()
			if nd > uint64(len(raw)) {
				return nil, errCorrupt
			}
			for j := uint64(0); j < nd; j++ {
				e.Detail = append(e.Detail, str(r.uvarint()))
			}
			if version < 2 {
				continue
			}
			na := r.uvarint()
			if na > uint64(len(raw)) {
				return nil, errCorrupt
			}
			for j := uint64(0); j < na; j++ {
				k, v := str(r.uvarint()), str(r.uvarint())
				if e.Attrs == nil {
					e.Attrs = map[string]string{}
				}
				e.Attrs[k] = v
			}
		}
	}
	if r.err != nil {
		return nil, r.err
	}
	return recs, nil
}

// causeBit is a cause's bit in a block's cause mask (unknown names: none).
func causeBit(name string) uint32 {
	c, ok := diag.ParseCause(name)
	if !ok || name == "" {
		return 0
	}
	return 1 << (uint(c) % 32)
}

// seriesBit is a series id's bit in a block's series mask.
func seriesBit(id uint32) uint64 { return 1 << (id % 64) }
