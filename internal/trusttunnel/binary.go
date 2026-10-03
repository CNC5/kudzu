package trusttunnel

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"runtime"
)

// EnsureBinary downloads trusttunnel_client to binaryPath from the official
// TrustTunnel/TrustTunnelClient GitHub release if it doesn't already exist.
func EnsureBinary(ctx context.Context, binaryPath, version string) error {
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

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("download trusttunnel_client: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download trusttunnel_client: HTTP %d", resp.StatusCode)
	}

	tmp := binaryPath + ".tmp"
	if err := extractClientFromTarGz(resp.Body, tmp); err != nil {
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
