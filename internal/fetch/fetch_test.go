package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func serve(body string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
}

func TestDownloadHashesBody(t *testing.T) {
	srv := serve("payload")
	defer srv.Close()
	path, sum, err := Download(context.Background(), srv.URL, t.TempDir(), 1024)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("payload"))
	if sum != hex.EncodeToString(want[:]) {
		t.Fatalf("sum = %s", sum)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", st.Mode())
	}
	if err := Verify(sum, strings.ToUpper(sum)); err != nil {
		t.Fatal(err)
	}
}

func TestDownloadSizeCapLeavesNoFile(t *testing.T) {
	srv := serve(strings.Repeat("x", 100))
	defer srv.Close()
	dir := t.TempDir()
	if _, _, err := Download(context.Background(), srv.URL, dir, 10); err == nil {
		t.Fatal("expected size error")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("leftover files: %v", ents)
	}
}

func TestVerifyMismatch(t *testing.T) {
	a := strings.Repeat("a", 64)
	b := strings.Repeat("b", 64)
	if err := Verify(a, b); err == nil {
		t.Fatal("expected mismatch")
	}
	if err := Verify(a, "short"); err == nil {
		t.Fatal("expected malformed-digest error")
	}
}

func TestParseDGST(t *testing.T) {
	got, err := ParseDGST([]byte("MD5= aa\nSHA2-256= " + strings.Repeat("c", 64) + "\nSHA2-512= dd\n"))
	if err != nil || got != strings.Repeat("c", 64) {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := ParseDGST([]byte("MD5= aa\n")); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseReleaseDigest(t *testing.T) {
	js := `{"assets":[{"name":"a.tgz","digest":"sha256:` + strings.Repeat("e", 64) + `"},{"name":"b.tgz","digest":""}]}`
	got, err := ParseReleaseDigest([]byte(js), "a.tgz")
	if err != nil || got != strings.Repeat("e", 64) {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := ParseReleaseDigest([]byte(js), "b.tgz"); err == nil {
		t.Fatal("expected no-digest error")
	}
	if _, err := ParseReleaseDigest([]byte(js), "missing"); err == nil {
		t.Fatal("expected not-found error")
	}
}

func TestExpectedPrefersPin(t *testing.T) {
	called := false
	sum, src, err := Expected(" abc ", func() (string, error) { called = true; return "x", nil })
	if err != nil || sum != "abc" || src != "config pin" || called {
		t.Fatalf("%q %q %v called=%v", sum, src, err, called)
	}
}
