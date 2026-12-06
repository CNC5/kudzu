package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeZip(t *testing.T, dir, name string, urls map[string]string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	w := NewWriter(f, Manifest{Platform: "linux/amd64", BuiltBy: "test"})
	for u, body := range urls {
		if _, err := w.Add(u, strings.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	}
	w.AddCore(CoreEntry{Name: "c", Version: "v1", AssetURL: "https://x/a"})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return p
}

func TestAppendOpenReplace(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base")
	os.WriteFile(base, []byte("#!/bin/sh\nexecutable body\n"), 0o755)

	// A plain file carries no bundle.
	if b, err := Open(base); err != nil || b != nil {
		t.Fatalf("plain file: %v, %v", b, err)
	}

	z1 := writeZip(t, dir, "1.zip", map[string]string{"https://x/a": "first"})
	out := filepath.Join(dir, "out")
	if err := Append(base, z1, out); err != nil {
		t.Fatal(err)
	}
	b, err := Open(out)
	if err != nil || b == nil {
		t.Fatalf("open: %v, %v", b, err)
	}
	if err := b.Verify(); err != nil {
		t.Fatal(err)
	}
	if b.Offset != int64(len("#!/bin/sh\nexecutable body\n")) {
		t.Fatalf("offset %d", b.Offset)
	}
	m := b.Manifest()
	sum := sha256.Sum256([]byte("first"))
	if m.Platform != "linux/amd64" || len(m.Cores) != 1 || m.URLs["https://x/a"].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("manifest %+v", m)
	}
	b.Close()

	// Appending to a bundled binary replaces its bundle.
	z2 := writeZip(t, dir, "2.zip", map[string]string{"https://x/b": "second"})
	out2 := filepath.Join(dir, "out2")
	if err := Append(out, z2, out2); err != nil {
		t.Fatal(err)
	}
	b, err = Open(out2)
	if err != nil || b == nil {
		t.Fatalf("reopen: %v", err)
	}
	defer b.Close()
	if b.Offset != int64(len("#!/bin/sh\nexecutable body\n")) {
		t.Fatalf("old bundle kept: offset %d", b.Offset)
	}
	if _, ok := b.Manifest().URLs["https://x/a"]; ok {
		t.Fatal("old bundle's url still listed")
	}

	Use(b)
	defer Use(nil)
	rc, ok, err := Fetch("https://x/b")
	if err != nil || !ok {
		t.Fatalf("fetch: %v %v", ok, err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if string(got) != "second" {
		t.Fatalf("body %q", got)
	}
	if _, ok, _ := Fetch("https://x/a"); ok {
		t.Fatal("fetched a url the bundle does not carry")
	}

	// A bare zip opens too.
	if bz, err := Open(z2); err != nil || bz == nil || bz.Offset != 0 {
		t.Fatalf("bare zip: %v, %v", bz, err)
	}
}

func TestVerifyCatchesCorruption(t *testing.T) {
	dir := t.TempDir()
	z := writeZip(t, dir, "z.zip", map[string]string{"https://x/a": "payload-payload"})
	raw, _ := os.ReadFile(z)
	i := strings.Index(string(raw), "payload-payload")
	raw[i] = 'X'
	os.WriteFile(z, raw, 0o600)
	b, err := Open(z)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.Verify(); err == nil {
		t.Fatal("corrupt entry verified")
	}
}

func TestMachine(t *testing.T) {
	self, _ := os.Executable()
	f, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if m, err := Machine(f); err != nil || (m != "amd64" && m != "arm64") {
		t.Fatalf("machine %q, %v", m, err)
	}
}
