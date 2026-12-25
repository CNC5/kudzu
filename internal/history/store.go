package history

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"kudzu/internal/fsutil"
)

const (
	segExt     = ".kzh"
	idxExt     = ".kzi"
	seriesFile = "series.json"
	dayLayout  = "20060102"
	// entrySize is one index entry: offset u64, length u32, count u32,
	// min and max time (unix ms) i64, series mask u64, kind mask u8 (and 3
	// spare), cause mask u32.
	entrySize = 48
	// flushRecords flushes a block once this many records are buffered.
	flushRecords = 512
)

// Options are a writable store's limits.
type Options struct {
	// Retention drops segments older than this; MaxBytes the oldest ones
	// past this total. Zero: no limit.
	Retention time.Duration
	MaxBytes  int64
}

// Store is one history directory. A writable store (Open) is the daemon's;
// any number of read-only ones (OpenReadOnly) may read it meanwhile, seeing
// what has been flushed.
type Store struct {
	dir      string
	readOnly bool
	opt      Options

	mu     sync.Mutex
	buf    []Record
	ids    map[string]uint32
	series []Series
}

// entry is one block's index entry.
type entry struct {
	off           uint64
	length, count uint32
	minT, maxT    int64
	seriesMask    uint64
	kindMask      uint8
	causeMask     uint32
}

func (e entry) marshal() []byte {
	b := make([]byte, entrySize)
	binary.LittleEndian.PutUint64(b[0:], e.off)
	binary.LittleEndian.PutUint32(b[8:], e.length)
	binary.LittleEndian.PutUint32(b[12:], e.count)
	binary.LittleEndian.PutUint64(b[16:], uint64(e.minT))
	binary.LittleEndian.PutUint64(b[24:], uint64(e.maxT))
	binary.LittleEndian.PutUint64(b[32:], e.seriesMask)
	b[40] = e.kindMask
	binary.LittleEndian.PutUint32(b[44:], e.causeMask)
	return b
}

func unmarshalEntry(b []byte) entry {
	return entry{
		off:        binary.LittleEndian.Uint64(b[0:]),
		length:     binary.LittleEndian.Uint32(b[8:]),
		count:      binary.LittleEndian.Uint32(b[12:]),
		minT:       int64(binary.LittleEndian.Uint64(b[16:])),
		maxT:       int64(binary.LittleEndian.Uint64(b[24:])),
		seriesMask: binary.LittleEndian.Uint64(b[32:]),
		kindMask:   b[40],
		causeMask:  binary.LittleEndian.Uint32(b[44:]),
	}
}

// Open opens (creating it 0700) the history directory dir for writing and
// repairs each segment's tail: a block written without its index entry, or
// a torn last entry, is cut off.
func Open(dir string, opt Options) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, opt: opt}
	if err := s.loadSeries(); err != nil {
		return nil, err
	}
	days, err := s.days()
	if err != nil {
		return nil, err
	}
	for _, d := range days {
		if err := s.repair(d); err != nil {
			return nil, fmt.Errorf("history %s: %w", d, err)
		}
	}
	return s, nil
}

// OpenReadOnly opens dir for queries only.
func OpenReadOnly(dir string) (*Store, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, readOnly: true}
	return s, s.loadSeries()
}

// SetOptions changes a writable store's limits.
func (s *Store) SetOptions(opt Options) {
	s.mu.Lock()
	s.opt = opt
	s.mu.Unlock()
}

// Dir is the store's directory.
func (s *Store) Dir() string { return s.dir }

func (s *Store) loadSeries() error {
	s.ids = map[string]uint32{}
	s.series = nil
	b, err := os.ReadFile(filepath.Join(s.dir, seriesFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &s.series); err != nil {
		return fmt.Errorf("history %s: %w", seriesFile, err)
	}
	for i, sr := range s.series {
		s.ids[sr.key()] = uint32(i)
	}
	return nil
}

// id is sr's series id, adding it (and saving the dictionary) when new.
// Called with mu held.
func (s *Store) id(sr Series) (uint32, error) {
	if id, ok := s.ids[sr.key()]; ok {
		return id, nil
	}
	id := uint32(len(s.series))
	s.series = append(s.series, sr)
	s.ids[sr.key()] = id
	b, err := json.Marshal(s.series)
	if err != nil {
		return 0, err
	}
	return id, fsutil.WriteFileAtomic(filepath.Join(s.dir, seriesFile), b, 0o600)
}

func (s *Store) seriesOf(id uint32) Series {
	if int(id) < len(s.series) {
		return s.series[id]
	}
	return Series{Hop: -1, Chain: fmt.Sprintf("?%d", id)}
}

// days lists the segment days present, oldest first.
func (s *Store) days() ([]string, error) {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if d, ok := strings.CutSuffix(e.Name(), segExt); ok {
			if _, err := time.Parse(dayLayout, d); err == nil {
				out = append(out, d)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func (s *Store) path(day, ext string) string { return filepath.Join(s.dir, day+ext) }

// readIndex reads a day's index entries, ignoring a torn last one.
func (s *Store) readIndex(day string) ([]entry, error) {
	b, err := os.ReadFile(s.path(day, idxExt))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]entry, 0, len(b)/entrySize)
	for i := 0; i+entrySize <= len(b); i += entrySize {
		out = append(out, unmarshalEntry(b[i:]))
	}
	return out, nil
}

// repair cuts a segment back to its last indexed block whose frame checks
// out, and the index to whole entries that point inside the segment.
func (s *Store) repair(day string) error {
	ents, err := s.readIndex(day)
	if err != nil {
		return err
	}
	seg, err := os.OpenFile(s.path(day, segExt), os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer seg.Close()
	st, err := seg.Stat()
	if err != nil {
		return err
	}
	keep := len(ents)
	for keep > 0 {
		e := ents[keep-1]
		if int64(e.off)+int64(e.length) <= st.Size() {
			if _, _, err := readFrame(seg, e); err == nil {
				break
			}
		}
		keep--
	}
	end := int64(0)
	if keep > 0 {
		end = int64(ents[keep-1].off) + int64(ents[keep-1].length)
	}
	if end != st.Size() {
		if err := seg.Truncate(end); err != nil {
			return err
		}
	}
	err = os.Truncate(s.path(day, idxExt), int64(keep*entrySize))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// readFrame reads and checks the block e indexes, returning its payload
// and block version.
func readFrame(f io.ReaderAt, e entry) ([]byte, int, error) {
	b := make([]byte, e.length)
	if _, err := f.ReadAt(b, int64(e.off)); err != nil {
		return nil, 0, err
	}
	if len(b) < frameHeader {
		return nil, 0, errCorrupt
	}
	v := blockVersion(b[:4])
	if v == 0 {
		return nil, 0, errCorrupt
	}
	n := binary.LittleEndian.Uint32(b[4:])
	if int(n) != len(b)-frameHeader || crc32.ChecksumIEEE(b[frameHeader:]) != binary.LittleEndian.Uint32(b[8:]) {
		return nil, 0, errCorrupt
	}
	return b[frameHeader:], v, nil
}

// Append buffers r, flushing a block once enough are buffered.
func (s *Store) Append(r Record) error {
	if s.readOnly {
		return errors.New("history: read-only")
	}
	if r.Time.IsZero() {
		r.Time = time.Now()
	}
	s.mu.Lock()
	s.buf = append(s.buf, r)
	full := len(s.buf) >= flushRecords
	s.mu.Unlock()
	if full {
		return s.Flush()
	}
	return nil
}

// Flush writes the buffered records as one block per day they fall on.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buf) == 0 {
		return nil
	}
	recs := s.buf
	s.buf = nil
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Time.Before(recs[j].Time) })
	for len(recs) > 0 {
		day := recs[0].Time.UTC().Format(dayLayout)
		n := 1
		for n < len(recs) && recs[n].Time.UTC().Format(dayLayout) == day {
			n++
		}
		if err := s.writeBlock(day, recs[:n]); err != nil {
			return err
		}
		recs = recs[n:]
	}
	return nil
}

// writeBlock appends one block to a day's segment, then its index entry:
// a crash between the two leaves a tail repair cuts off.
func (s *Store) writeBlock(day string, recs []Record) error {
	ids := make([]uint32, len(recs))
	e := entry{count: uint32(len(recs)), minT: recs[0].Time.UnixMilli(), maxT: recs[len(recs)-1].Time.UnixMilli()}
	for i, r := range recs {
		id, err := s.id(r.Series)
		if err != nil {
			return err
		}
		ids[i] = id
		e.seriesMask |= seriesBit(id)
		e.kindMask |= 1 << r.Kind
		e.causeMask |= causeBit(r.Cause)
	}
	payload, err := encodeBlock(recs, ids, 2)
	if err != nil {
		return err
	}
	frame := make([]byte, frameHeader, frameHeader+len(payload))
	copy(frame, frameMagic)
	binary.LittleEndian.PutUint32(frame[4:], uint32(len(payload)))
	binary.LittleEndian.PutUint32(frame[8:], crc32.ChecksumIEEE(payload))
	frame = append(frame, payload...)

	seg, err := os.OpenFile(s.path(day, segExt), os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer seg.Close()
	st, err := seg.Stat()
	if err != nil {
		return err
	}
	e.off, e.length = uint64(st.Size()), uint32(len(frame))
	if _, err := seg.Write(frame); err != nil {
		return err
	}
	idx, err := os.OpenFile(s.path(day, idxExt), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer idx.Close()
	_, err = idx.Write(e.marshal())
	return err
}

// Close flushes what is buffered.
func (s *Store) Close() error {
	if s.readOnly {
		return nil
	}
	return s.Flush()
}

// Prune removes segments past the retention, then the oldest ones while the
// history is over its size limit (never today's).
func (s *Store) Prune(now time.Time) error {
	if s.readOnly {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	days, err := s.days()
	if err != nil {
		return err
	}
	today := now.UTC().Format(dayLayout)
	var sizes []int64
	var total int64
	for _, d := range days {
		var n int64
		for _, ext := range []string{segExt, idxExt} {
			if st, err := os.Stat(s.path(d, ext)); err == nil {
				n += st.Size()
			}
		}
		sizes = append(sizes, n)
		total += n
	}
	for i, d := range days {
		if d == today {
			break
		}
		t, _ := time.Parse(dayLayout, d)
		old := s.opt.Retention > 0 && now.Sub(t.Add(24*time.Hour)) > s.opt.Retention
		big := s.opt.MaxBytes > 0 && total > s.opt.MaxBytes
		if !old && !big {
			break
		}
		os.Remove(s.path(d, segExt))
		os.Remove(s.path(d, idxExt))
		total -= sizes[i]
	}
	return nil
}

// Size is the history's total size on disk.
func (s *Store) Size() int64 {
	var n int64
	ents, _ := os.ReadDir(s.dir)
	for _, e := range ents {
		if info, err := e.Info(); err == nil {
			n += info.Size()
		}
	}
	return n
}
