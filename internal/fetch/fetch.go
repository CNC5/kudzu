// Package fetch downloads release archives and verifies them against a SHA-256
// digest, failing closed on any mismatch.
package fetch

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// MaxArchiveBytes caps a downloaded release archive.
const MaxArchiveBytes = 256 << 20

// Download streams url into a new temp file in dir (0600) and returns its path
// and hex SHA-256. The caller removes the file. A body larger than maxBytes is
// an error.
func Download(ctx context.Context, url, dir string, maxBytes int64) (path, sum string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	f, err := os.CreateTemp(dir, ".kudzu-download-*")
	if err != nil {
		return "", "", err
	}
	defer func() {
		if err != nil {
			os.Remove(f.Name())
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxBytes+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", "", err
	}
	if n > maxBytes {
		err = fmt.Errorf("download exceeds %d bytes", maxBytes)
		return "", "", err
	}
	return f.Name(), hex.EncodeToString(h.Sum(nil)), nil
}

// Get fetches a small text document (digest file, API response).
func Get(ctx context.Context, url string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

// Verify compares two hex SHA-256 digests (case-insensitive, constant time).
func Verify(got, want string) error {
	want = strings.ToLower(strings.TrimSpace(want))
	if len(want) != sha256.Size*2 {
		return fmt.Errorf("expected digest %q is not a SHA-256 hex string", want)
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(got)), []byte(want)) != 1 {
		return fmt.Errorf("sha256 mismatch: got %s, want %s", got, want)
	}
	return nil
}

// ParseDGST extracts the SHA2-256 value from an Xray-style .dgst file.
func ParseDGST(data []byte) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "SHA2-256") {
			return strings.TrimSpace(v), nil
		}
	}
	return "", fmt.Errorf("no SHA2-256 entry in digest file")
}

// ParseReleaseDigest finds asset in a GitHub release API response and returns
// its sha256 digest.
func ParseReleaseDigest(data []byte, asset string) (string, error) {
	var rel struct {
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(data, &rel); err != nil {
		return "", err
	}
	for _, a := range rel.Assets {
		if a.Name != asset {
			continue
		}
		sum, ok := strings.CutPrefix(a.Digest, "sha256:")
		if !ok {
			return "", fmt.Errorf("release asset %s has no sha256 digest", asset)
		}
		return sum, nil
	}
	return "", fmt.Errorf("release asset %s not found", asset)
}

// Expected resolves the digest to verify against: the operator's pin when set,
// otherwise whatever lookup returns. source names which one was used.
func Expected(pin string, lookup func() (string, error)) (sum, source string, err error) {
	if strings.TrimSpace(pin) != "" {
		return strings.TrimSpace(pin), "config pin", nil
	}
	sum, err = lookup()
	if err != nil {
		return "", "", fmt.Errorf("no published digest to verify against (set a sha256 pin in config): %w", err)
	}
	return sum, "release digest", nil
}
