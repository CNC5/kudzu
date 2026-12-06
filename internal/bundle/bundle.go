// Package bundle is the zip of release assets appended to the kudzu
// executable, so a host installs one file and still gets verified core
// binaries without network access.
//
// Layout: the executable, then a zip, then a 16-byte trailer: the magic
// "KUDZUBND" and the zip's length (uint64, big endian). The zip holds
// manifest.json and one entry per asset. A bare zip (no executable, no
// trailer) is a bundle too, for building and inspecting.
package bundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"time"
)

// Format is the manifest format this package writes and reads.
const Format = 1

const (
	magic        = "KUDZUBND"
	trailerSize  = 16
	manifestName = "manifest.json"
)

// SelfPath names the running executable to Open.
const SelfPath = ""

// Manifest describes a bundle.
type Manifest struct {
	Format int `json:"format"`
	// Platform is the GOOS/GOARCH the assets are for.
	Platform  string    `json:"platform"`
	BuiltBy   string    `json:"built_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// URLs maps a download URL to the entry that holds its body.
	URLs  map[string]URLEntry `json:"urls"`
	Cores []CoreEntry         `json:"cores,omitempty"`
}

// URLEntry is one stored download.
type URLEntry struct {
	Entry  string `json:"entry"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// CoreEntry is a core whose asset the bundle carries.
type CoreEntry struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Platform string `json:"platform"`
	// SHA256 is the asset's verified digest.
	SHA256   string `json:"sha256"`
	AssetURL string `json:"asset_url"`
	// Manifest is the core's manifest YAML as built.
	Manifest string `json:"manifest,omitempty"`
}

// Bundle is an opened bundle.
type Bundle struct {
	// Offset is where the zip starts in the file.
	Offset int64
	f      *os.File
	zr     *zip.Reader
	m      Manifest
}

// Self opens the running executable's bundle; nil when it carries none.
func Self() (*Bundle, error) { return Open(SelfPath) }

// Open opens path's bundle (SelfPath: the running executable). It returns
// nil, nil for a file that carries none, and an error for one whose bundle is
// damaged.
func Open(path string) (*Bundle, error) {
	if path == SelfPath {
		p, err := os.Executable()
		if err != nil {
			return nil, err
		}
		path = p
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	b, err := open(f)
	if b == nil {
		f.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("%s: bundle: %w", path, err)
	}
	return b, nil
}

func open(f *os.File) (*Bundle, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	off, zlen, ok, err := trailer(f, size)
	if err != nil {
		return nil, err
	}
	if !ok {
		// A bare zip holding a manifest is a bundle; anything else carries
		// none.
		zr, err := zip.NewReader(f, size)
		if err != nil || !hasManifest(zr) {
			return nil, nil
		}
		off, zlen = 0, size
	}
	zr, err := zip.NewReader(io.NewSectionReader(f, off, zlen), zlen)
	if err != nil {
		return nil, err
	}
	b := &Bundle{Offset: off, f: f, zr: zr}
	rc, err := zr.Open(manifestName)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	if err := json.NewDecoder(rc).Decode(&b.m); err != nil {
		return nil, fmt.Errorf("%s: %w", manifestName, err)
	}
	if b.m.Format != Format {
		return nil, fmt.Errorf("format %d, this kudzu reads %d", b.m.Format, Format)
	}
	return b, nil
}

// trailer finds the appended zip: its offset and length.
func trailer(f io.ReaderAt, size int64) (off, zlen int64, ok bool, err error) {
	if size < trailerSize {
		return 0, 0, false, nil
	}
	var t [trailerSize]byte
	if _, err := f.ReadAt(t[:], size-trailerSize); err != nil {
		return 0, 0, false, err
	}
	if string(t[:8]) != magic {
		return 0, 0, false, nil
	}
	n := binary.BigEndian.Uint64(t[8:])
	if n == 0 || n > uint64(size-trailerSize) {
		return 0, 0, false, errors.New("trailer names a zip larger than the file")
	}
	zlen = int64(n)
	return size - trailerSize - zlen, zlen, true, nil
}

func hasManifest(zr *zip.Reader) bool {
	for _, f := range zr.File {
		if f.Name == manifestName {
			return true
		}
	}
	return false
}

// Manifest is the bundle's manifest.
func (b *Bundle) Manifest() Manifest { return b.m }

// Close closes the bundle's file.
func (b *Bundle) Close() error { return b.f.Close() }

// Get opens the stored body of url; ok is false when the bundle does not
// carry it.
func (b *Bundle) Get(url string) (rc io.ReadCloser, size int64, ok bool, err error) {
	e, ok := b.m.URLs[url]
	if !ok {
		return nil, 0, false, nil
	}
	rc, err = b.zr.Open(e.Entry)
	return rc, e.Size, true, err
}

// Verify reads every stored body and checks its digest.
func (b *Bundle) Verify() error {
	urls := make([]string, 0, len(b.m.URLs))
	for u := range b.m.URLs {
		urls = append(urls, u)
	}
	sort.Strings(urls)
	for _, u := range urls {
		e := b.m.URLs[u]
		rc, err := b.zr.Open(e.Entry)
		if err != nil {
			return fmt.Errorf("%s: %w", u, err)
		}
		h := sha256.New()
		_, err = io.Copy(h, rc)
		rc.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", u, err)
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != e.SHA256 {
			return fmt.Errorf("%s: sha256 %s, manifest says %s", u, got, e.SHA256)
		}
	}
	return nil
}

// active is the bundle downloads are served from first.
var active atomic.Pointer[Bundle]

// Use makes b the bundle Fetch serves from; nil stops serving.
func Use(b *Bundle) { active.Store(b) }

// Fetch opens url's body from the active bundle; ok is false when there is
// no active bundle or it does not carry url.
func Fetch(url string) (rc io.ReadCloser, ok bool, err error) {
	b := active.Load()
	if b == nil {
		return nil, false, nil
	}
	rc, _, ok, err = b.Get(url)
	return rc, ok, err
}

// Writer writes a bundle zip.
type Writer struct {
	zw *zip.Writer
	m  Manifest
}

// NewWriter starts a bundle zip on w; m's URLs and Cores fill as entries are
// added.
func NewWriter(w io.Writer, m Manifest) *Writer {
	m.Format = Format
	m.URLs = map[string]URLEntry{}
	m.Cores = nil
	return &Writer{zw: zip.NewWriter(w), m: m}
}

// Has reports whether url is already stored.
func (w *Writer) Has(url string) bool {
	_, ok := w.m.URLs[url]
	return ok
}

// Add stores r's body as url's and returns its sha256.
func (w *Writer) Add(url string, r io.Reader) (string, error) {
	if w.Has(url) {
		return w.m.URLs[url].SHA256, nil
	}
	name := fmt.Sprintf("urls/%d", len(w.m.URLs))
	// Release assets are compressed already.
	fw, err := w.zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(fw, h), r)
	if err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	w.m.URLs[url] = URLEntry{Entry: name, SHA256: sum, Size: n}
	return sum, nil
}

// AddCore records a core in the manifest.
func (w *Writer) AddCore(c CoreEntry) { w.m.Cores = append(w.m.Cores, c) }

// Close writes the manifest and finishes the zip (not the writer under it).
func (w *Writer) Close() error {
	fw, err := w.zw.Create(manifestName)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(fw)
	enc.SetIndent("", "  ")
	if err := enc.Encode(w.m); err != nil {
		return err
	}
	return w.zw.Close()
}

// Append writes out: base (without any bundle it already carries), then the
// zip at zipPath, then the trailer. base may be SelfPath.
func Append(base, zipPath, out string) error {
	if base == SelfPath {
		p, err := os.Executable()
		if err != nil {
			return err
		}
		base = p
	}
	bf, err := os.Open(base)
	if err != nil {
		return err
	}
	defer bf.Close()
	st, err := bf.Stat()
	if err != nil {
		return err
	}
	n := st.Size()
	if off, _, ok, err := trailer(bf, n); err != nil {
		return fmt.Errorf("%s: %w", base, err)
	} else if ok {
		n = off
	}
	zf, err := os.Open(zipPath)
	if err != nil {
		return err
	}
	defer zf.Close()

	tmp, err := os.CreateTemp(filepath.Dir(out), ".kudzu-bundled-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, io.NewSectionReader(bf, 0, n)); err != nil {
		tmp.Close()
		return err
	}
	zlen, err := io.Copy(tmp, zf)
	if err != nil {
		tmp.Close()
		return err
	}
	var t bytes.Buffer
	t.WriteString(magic)
	binary.Write(&t, binary.BigEndian, uint64(zlen))
	if _, err := tmp.Write(t.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), out)
}

// Machine is the GOARCH an ELF executable is built for: amd64 or arm64, else
// an error.
func Machine(r io.ReaderAt) (string, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return "", err
	}
	switch f.Machine {
	case elf.EM_X86_64:
		return "amd64", nil
	case elf.EM_AARCH64:
		return "arm64", nil
	}
	return "", fmt.Errorf("unsupported ELF machine %s", f.Machine)
}
