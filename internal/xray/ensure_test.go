package xray

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeZip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("xray")
	w.Write([]byte("binary"))
	zw.Close()
	return buf.Bytes()
}

func releaseServer(zipData []byte, dgst string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".dgst") {
			w.Write([]byte("SHA2-256= " + dgst + "\n"))
			return
		}
		w.Write(zipData)
	}))
}

func newTestManager(t *testing.T, srv *httptest.Server, pin string) (*Manager, string) {
	bin := filepath.Join(t.TempDir(), "xray-bin")
	m := NewManager(bin, "v1")
	m.releaseBase = srv.URL
	m.SetSHA256(pin)
	return m, bin
}

func TestEnsureBinaryVerifiesPublishedDigest(t *testing.T) {
	z := makeZip(t)
	sum := sha256.Sum256(z)
	srv := releaseServer(z, hex.EncodeToString(sum[:]))
	defer srv.Close()
	m, bin := newTestManager(t, srv, "")
	if err := m.EnsureBinary(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(bin); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("binary missing or wrong mode: %v %v", st, err)
	}
	if ents, _ := os.ReadDir(filepath.Dir(bin)); len(ents) != 1 {
		t.Fatalf("temp files left behind: %v", ents)
	}
}

func TestEnsureBinaryFailsClosedOnMismatch(t *testing.T) {
	z := makeZip(t)
	for name, pin := range map[string]string{"published digest": "", "pin": strings.Repeat("0", 64)} {
		t.Run(name, func(t *testing.T) {
			srv := releaseServer(z, strings.Repeat("0", 64))
			defer srv.Close()
			m, bin := newTestManager(t, srv, pin)
			if err := m.EnsureBinary(context.Background()); err == nil {
				t.Fatal("expected verification error")
			}
			if ents, _ := os.ReadDir(filepath.Dir(bin)); len(ents) != 0 {
				t.Fatalf("files left behind: %v", ents)
			}
		})
	}
}

func TestEnsureBinaryPinOverridesPublishedDigest(t *testing.T) {
	z := makeZip(t)
	sum := sha256.Sum256(z)
	srv := releaseServer(z, strings.Repeat("0", 64)) // bogus published digest
	defer srv.Close()
	m, _ := newTestManager(t, srv, hex.EncodeToString(sum[:]))
	if err := m.EnsureBinary(context.Background()); err != nil {
		t.Fatal(err)
	}
}
