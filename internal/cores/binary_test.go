package cores

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// serveTLS serves files over https and points the default client at it.
func serveTLS(t *testing.T, files map[string][]byte) (string, *int) {
	t.Helper()
	hits := new(int)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits++
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	prev := http.DefaultClient.Transport
	http.DefaultClient.Transport = srv.Client().Transport
	t.Cleanup(func() { http.DefaultClient.Transport = prev })
	return srv.URL, hits
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func zipOf(t *testing.T, name string, body []byte) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.Create(name)
	w.Write(body)
	zw.Close()
	return b.Bytes()
}

func tarGzOf(t *testing.T, name string, body []byte) []byte {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: filepath.Dir(name), Typeflag: tar.TypeDir, Mode: 0o755})
	tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(body))})
	tw.Write(body)
	tw.Close()
	gz.Close()
	return b.Bytes()
}

func spec(url, format, member, pin string, digest *Digest) *CoreSpec {
	arch := strings.SplitN(Platform(), "/", 2)[1]
	return &CoreSpec{
		Version:   "v1.2.3",
		Platforms: map[string]PlatformAsset{Platform(): {Arch: arch, SHA256: pin}},
		Source:    Source{URL: url, Digest: digest, Archive: Archive{Format: format, Member: member}},
		Boot:      Boot{Config: BootConfig{File: "c.json", Format: "json"}},
	}
}

func TestEnsureBinaryFormats(t *testing.T) {
	bin := []byte("#!/bin/sh\necho core\n")
	member := "core-v1.2.3/core"
	zipped, tgz := zipOf(t, member, bin), tarGzOf(t, member, bin)
	base, hits := serveTLS(t, map[string][]byte{
		"/raw":         bin,
		"/a.zip":       zipped,
		"/a.zip.dgst":  []byte("MD5= 00\nSHA2-256= " + sum(zipped) + "\n"),
		"/a.tar.gz":    tgz,
		"/SHA256SUMS":  []byte(fmt.Sprintf("%s  other.tar.gz\n%s  a.tar.gz\n", sum(bin), sum(tgz))),
		"/wrong.zip":   zipped,
		"/nomember.gz": tgz,
	})
	for name, s := range map[string]*CoreSpec{
		"raw pinned":         spec(base+"/raw", "raw", "", sum(bin), nil),
		"zip xray-dgst":      spec(base+"/a.zip", "zip", "core-{{.Version}}/core", "", &Digest{URL: "{{.URL}}.dgst", Format: "xray-dgst"}),
		"tar.gz sha256sum":   spec(base+"/a.tar.gz", "tar.gz", member, "", &Digest{URL: base + "/SHA256SUMS", Format: "sha256sum"}),
		"zip pinned, digest": spec(base+"/a.zip", "zip", member, sum(zipped), &Digest{URL: base + "/missing", Format: "xray-dgst"}),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p, err := EnsureBinary(dir, "core", s)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(p)
			if !bytes.Equal(got, bin) {
				t.Fatalf("installed %q", got)
			}
			if st, _ := os.Stat(p); st.Mode().Perm()&0o100 == 0 {
				t.Fatalf("not executable: %v", st.Mode())
			}
			// Installed: a second call reuses it.
			before := *hits
			if p2, err := EnsureBinary(dir, "core", s); err != nil || p2 != p {
				t.Fatalf("second call %q, %v", p2, err)
			}
			if s.Platforms[Platform()].SHA256 != "" && *hits != before {
				t.Fatal("a pinned install fetched again")
			}
		})
	}

	// A version dir left without the binary is replaced, not fatal.
	t.Run("stale version dir", func(t *testing.T) {
		dir := t.TempDir()
		s := spec(base+"/raw", "raw", "", sum(bin), nil)
		stale := filepath.Join(dir, "cores", "core", sum(bin))
		os.MkdirAll(stale, 0o700)
		os.WriteFile(filepath.Join(stale, "bin"), []byte("old"), 0o700)
		p, err := EnsureBinary(dir, "core", s)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(p); !bytes.Equal(got, bin) {
			t.Fatalf("installed %q", got)
		}
	})

	for name, s := range map[string]*CoreSpec{
		"pin mismatch":   spec(base+"/wrong.zip", "zip", member, sum([]byte("other")), nil),
		"missing member": spec(base+"/nomember.gz", "tar.gz", "core/elsewhere", sum(tgz), nil),
		"unverifiable":   spec(base+"/raw", "raw", "", "", nil),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := EnsureBinary(dir, "core", s); err == nil {
				t.Fatal("installed")
			}
			if ents, _ := os.ReadDir(filepath.Join(dir, "cores", "core")); len(ents) != 0 {
				t.Fatalf("left behind %v", ents)
			}
		})
	}
}
