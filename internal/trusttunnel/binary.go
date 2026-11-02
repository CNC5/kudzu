package trusttunnel

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"runtime"

	"kudzu/internal/fetch"
)

// EnsureBinary downloads trusttunnel_client to binaryPath from the official
// TrustTunnel/TrustTunnelClient GitHub release if it doesn't already exist.
func EnsureBinary(ctx context.Context, binaryPath, version, pin string) error {
	if _, err := os.Stat(binaryPath); err == nil {
		return nil
	}
	if version == "" {
		return fmt.Errorf("trusttunnel_client not found at %q and trusttunnel_version not set in config", binaryPath)
	}

	var arch string
	switch runtime.GOARCH {
	case "amd64":
		arch = "x86_64"
	case "arm64":
		arch = "aarch64"
	default:
		return fmt.Errorf("no trusttunnel_client release for %s; install it at %q manually", runtime.GOARCH, binaryPath)
	}

	url := fmt.Sprintf("https://github.com/TrustTunnel/TrustTunnelClient/releases/download/%s/trusttunnel_client-%s-linux-%s.tar.gz", version, version, arch)
	slog.Info("downloading trusttunnel_client", "url", url)

	archive, sum, err := fetch.Download(ctx, url, filepath.Dir(binaryPath), fetch.MaxArchiveBytes)
	if err != nil {
		return fmt.Errorf("download trusttunnel_client: %w", err)
	}
	defer os.Remove(archive)

	asset := fmt.Sprintf("trusttunnel_client-%s-linux-%s.tar.gz", version, arch)
	want, source, err := fetch.Expected(pin, func() (string, error) {
		api := fmt.Sprintf("https://api.github.com/repos/TrustTunnel/TrustTunnelClient/releases/tags/%s", version)
		data, err := fetch.Get(ctx, api, 4<<20)
		if err != nil {
			return "", err
		}
		return fetch.ParseReleaseDigest(data, asset)
	})
	if err != nil {
		return fmt.Errorf("verify trusttunnel_client: %w", err)
	}
	if err := fetch.Verify(sum, want); err != nil {
		return fmt.Errorf("verify trusttunnel_client (%s): %w", source, err)
	}
	slog.Info("trusttunnel_client archive verified", "sha256", sum, "source", source)

	tmp := binaryPath + ".tmp"
	af, err := os.Open(archive)
	if err != nil {
		return err
	}
	err = extractClientFromTarGz(af, tmp)
	af.Close()
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("extract trusttunnel_client: %w", err)
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, binaryPath); err != nil {
		os.Remove(tmp)
		return err
	}
	slog.Info("trusttunnel_client binary ready", "path", binaryPath)
	return nil
}

// extractClientFromTarGz writes the archive's */trusttunnel_client entry to destPath.
func extractClientFromTarGz(r io.Reader, destPath string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("trusttunnel_client not found in archive")
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg || path.Base(hdr.Name) != "trusttunnel_client" {
			continue
		}
		dst, err := os.Create(destPath)
		if err != nil {
			return err
		}
		_, err = io.Copy(dst, tr)
		if cerr := dst.Close(); err == nil {
			err = cerr
		}
		return err
	}
}
