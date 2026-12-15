package cores

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"kudzu/internal/bundle"
)

const (
	// maxAsset bounds a release asset's size.
	maxAsset = 512 << 20
	// maxDigest bounds a digest file's size.
	maxDigest = 64 << 10
	// fetchTimeout bounds one download.
	fetchTimeout = 10 * time.Minute
)

// Asset is a Core's release asset for one platform.
type Asset struct {
	Platform string
	URL      string
	// Pin is the platform's pinned sha256, if any.
	Pin string
	// DigestURL and DigestFormat name the published digest, if any.
	DigestURL    string
	DigestFormat string
	Format       string
	// Member is the binary's path inside the archive.
	Member string
}

// AssetFor expands spec's source for platform.
func AssetFor(spec *CoreSpec, platform string) (*Asset, error) {
	if spec.Source.System != nil {
		return nil, errors.New("a system core has no release asset")
	}
	pl, ok := spec.Platforms[platform]
	if !ok {
		return nil, fmt.Errorf("no platform entry for %s", platform)
	}
	goos, _, _ := strings.Cut(platform, "/")
	data := map[string]string{"Version": spec.Version, "OS": goos, "Arch": pl.Arch}
	a := &Asset{Platform: platform, Pin: pl.SHA256, Format: spec.Source.Archive.Format}
	var err error
	if a.URL, err = renderString(spec.Source.URL, data); err != nil {
		return nil, fmt.Errorf("source.url: %w", err)
	}
	if !strings.HasPrefix(a.URL, "https://") {
		return nil, fmt.Errorf("source.url expands to %q, not an https:// URL", a.URL)
	}
	data["URL"] = a.URL
	if d := spec.Source.Digest; d != nil {
		if a.DigestURL, err = renderString(d.URL, data); err != nil {
			return nil, fmt.Errorf("source.digest.url: %w", err)
		}
		if !strings.HasPrefix(a.DigestURL, "https://") {
			return nil, fmt.Errorf("source.digest.url expands to %q, not an https:// URL", a.DigestURL)
		}
		a.DigestFormat = d.Format
	}
	if m := spec.Source.Archive.Member; m != "" {
		if a.Member, err = renderString(m, data); err != nil {
			return nil, fmt.Errorf("source.archive.member: %w", err)
		}
		if a.Member != path.Clean(a.Member) || path.IsAbs(a.Member) || strings.HasPrefix(a.Member, "../") {
			return nil, fmt.Errorf("source.archive.member %q: want a relative path", a.Member)
		}
	}
	if a.Pin == "" && a.DigestURL == "" {
		return nil, fmt.Errorf("%s has neither a pinned sha256 nor a digest file, so it cannot be verified", platform)
	}
	return a, nil
}

// binName is the installed executable's file name.
func (a *Asset) binName(core string) string {
	if a.Member != "" {
		return path.Base(a.Member)
	}
	return core
}

// Want is the sha256 the asset must have: the pin, else the published
// digest (fetched from the bundle or the network).
func (a *Asset) Want(ctx context.Context) (string, error) {
	if a.Pin != "" {
		return a.Pin, nil
	}
	rc, err := fetch(ctx, a.DigestURL, maxDigest)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	return parseDigest(rc, a.DigestFormat, path.Base(a.URL))
}

// parseDigest reads the asset's sha256 out of a digest file.
func parseDigest(r io.Reader, format, assetName string) (string, error) {
	sc := bufio.NewScanner(io.LimitReader(r, maxDigest))
	var only string
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch format {
		case "xray-dgst":
			if v, ok := strings.CutPrefix(line, "SHA2-256="); ok {
				if v = strings.ToLower(strings.TrimSpace(v)); sha256RE.MatchString(v) {
					return v, nil
				}
			}
		case "sha256sum":
			f := strings.Fields(line)
			if len(f) == 0 || !sha256RE.MatchString(strings.ToLower(f[0])) {
				continue
			}
			n++
			only = strings.ToLower(f[0])
			if len(f) > 1 && strings.TrimPrefix(f[1], "*") == assetName {
				return only, nil
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if format == "sha256sum" && n == 1 {
		return only, nil
	}
	return "", fmt.Errorf("no sha256 for %s in the %s digest", assetName, format)
}

// fetch opens url's body: from the active bundle when it carries url, else
// over https.
func fetch(ctx context.Context, url string, limit int64) (io.ReadCloser, error) {
	if rc, ok, err := bundle.Fetch(url); ok || err != nil {
		if err != nil {
			return nil, fmt.Errorf("bundle: %s: %w", url, err)
		}
		return rc, nil
	}
	if !strings.HasPrefix(url, "https://") {
		return nil, fmt.Errorf("fetch %s: not an https:// URL", url)
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("fetch %s: %w", url, err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("fetch %s: %s", url, resp.Status)
	}
	return &limitedBody{r: io.LimitReader(resp.Body, limit+1), c: resp.Body, cancel: cancel, limit: limit}, nil
}

type limitedBody struct {
	r      io.Reader
	c      io.Closer
	cancel context.CancelFunc
	limit  int64
	n      int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.n += int64(n)
	if b.n > b.limit {
		return n, fmt.Errorf("larger than %d bytes", b.limit)
	}
	return n, err
}

func (b *limitedBody) Close() error {
	b.cancel()
	return b.c.Close()
}

// download fetches a's asset into dir, verified against want, and returns
// its path.
func (a *Asset) download(ctx context.Context, dir, want string) (string, error) {
	rc, err := fetch(ctx, a.URL, maxAsset)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	f, err := os.CreateTemp(dir, "asset-")
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), rc)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("fetch %s: %w", a.URL, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		os.Remove(f.Name())
		return "", fmt.Errorf("%s: sha256 %s, want %s", a.URL, got, want)
	}
	return f.Name(), nil
}

// extract copies the binary out of the asset at src into dst.
func (a *Asset) extract(src, dst string) error {
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o700)
	if err != nil {
		return err
	}
	err = a.copyMember(src, out)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

func (a *Asset) copyMember(src string, out io.Writer) error {
	switch a.Format {
	case "raw":
		f, err := os.Open(src)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(out, f)
		return err
	case "zip":
		zr, err := zip.OpenReader(src)
		if err != nil {
			return err
		}
		defer zr.Close()
		for _, f := range zr.File {
			if f.Name != a.Member {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			defer rc.Close()
			_, err = io.Copy(out, io.LimitReader(rc, maxAsset))
			return err
		}
	case "tar.gz":
		f, err := os.Open(src)
		if err != nil {
			return err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			if path.Clean(h.Name) != a.Member || h.Typeflag != tar.TypeReg {
				continue
			}
			_, err = io.Copy(out, io.LimitReader(tr, maxAsset))
			return err
		}
	default:
		return fmt.Errorf("archive format %q", a.Format)
	}
	return fmt.Errorf("%s has no member %s", path.Base(a.URL), a.Member)
}

// EnsureBinary installs core name's binary for this platform under
// <dataDir>/cores/<name>/<sha256>/ unless it is there already, and returns
// its path. The asset is verified before anything is installed.
func EnsureBinary(dataDir, name string, spec *CoreSpec) (string, error) {
	a, err := AssetFor(spec, Platform())
	if err != nil {
		return "", fmt.Errorf("core %s: %w", name, err)
	}
	ctx := context.Background()
	root := filepath.Join(dataDir, "cores", name)
	// A pinned asset installed before needs no network at all.
	if a.Pin != "" {
		p := filepath.Join(root, a.Pin, a.binName(name))
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
	}
	want, err := a.Want(ctx)
	if err != nil {
		return "", fmt.Errorf("core %s: %w", name, err)
	}
	dir := filepath.Join(root, want)
	bin := filepath.Join(dir, a.binName(name))
	if st, err := os.Stat(bin); err == nil && st.Mode().IsRegular() {
		return bin, nil
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	removeStaleStages(root)
	stage, err := os.MkdirTemp(root, ".stage-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	asset, err := a.download(ctx, stage, want)
	if err != nil {
		return "", fmt.Errorf("core %s: %w", name, err)
	}
	if err := a.extract(asset, filepath.Join(stage, a.binName(name))); err != nil {
		return "", fmt.Errorf("core %s: extract: %w", name, err)
	}
	os.Remove(asset)
	// The stage becomes the version dir in one rename; a concurrent install
	// of the same digest that won the race is as good.
	if err := os.Rename(stage, dir); err != nil {
		if _, serr := os.Stat(bin); serr == nil {
			return bin, nil
		}
		// A version dir without the binary (an interrupted or foreign
		// install) is replaced.
		if rerr := os.RemoveAll(dir); rerr != nil {
			return "", err
		}
		if err := os.Rename(stage, dir); err != nil {
			return "", err
		}
	}
	return bin, nil
}

// systemProbeTimeout bounds a system core's version probe.
const systemProbeTimeout = 5 * time.Second

// SystemBinary finds a system core's executable (each name in its paths,
// then on PATH) and checks the installed version against the CoreConfig's
// coreVersions when the Core says how to read it.
func SystemBinary(e *Entry) (string, error) {
	sys := e.Spec.Source.System
	found := ""
	for _, n := range sys.Names {
		for _, d := range sys.Paths {
			p := filepath.Join(d, n)
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
				found = p
				break
			}
		}
		if found == "" {
			if p, err := exec.LookPath(n); err == nil {
				found, _ = filepath.Abs(p)
			}
		}
		if found != "" {
			break
		}
	}
	if found == "" {
		return "", fmt.Errorf("core %s: %s is not installed (searched %s and PATH); install it from the system's packages or set cores.binaries.%s",
			e.Name, strings.Join(sys.Names, " or "), strings.Join(sys.Paths, ", "), e.Name)
	}
	if sys.Version == nil || e.Config.CoreVersions == "" {
		return found, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), systemProbeTimeout)
	defer cancel()
	// Some clients print their version and exit non-zero; the output is
	// what counts.
	out, _ := exec.CommandContext(ctx, found, sys.Version.Args...).CombinedOutput()
	m := regexp.MustCompile(sys.Version.Regex).FindSubmatch(out)
	if m == nil {
		return "", fmt.Errorf("core %s: cannot read the version of %s from its output", e.Name, found)
	}
	con, _ := parseConstraint(e.Config.CoreVersions)
	if v := string(m[1]); !con.admits(v) {
		return "", fmt.Errorf("core %s: %s is version %s; its CoreConfig renders %s", e.Name, found, v, e.Config.CoreVersions)
	}
	return found, nil
}

// removeStaleStages drops stage dirs an interrupted install left behind;
// only old ones, so a concurrent install's stage survives.
func removeStaleStages(root string) {
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), ".stage-") {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > time.Hour {
			os.RemoveAll(filepath.Join(root, e.Name()))
		}
	}
}

// BundleCore downloads core name's asset (and digest file) for platform,
// verifies and test-extracts it, and stores them in w under their URLs.
func BundleCore(w *bundle.Writer, stage, platform, name string, spec *CoreSpec, manifest string) (bundle.CoreEntry, error) {
	a, err := AssetFor(spec, platform)
	if err != nil {
		return bundle.CoreEntry{}, err
	}
	ctx := context.Background()
	if a.DigestURL != "" {
		// Carried even when pinned, so a cores.files manifest that drops
		// the pin still installs offline.
		rc, err := fetch(ctx, a.DigestURL, maxDigest)
		if err != nil {
			if a.Pin == "" {
				return bundle.CoreEntry{}, err
			}
		} else {
			_, err = w.Add(a.DigestURL, rc)
			rc.Close()
			if err != nil {
				return bundle.CoreEntry{}, err
			}
		}
	}
	want, err := a.Want(ctx)
	if err != nil {
		return bundle.CoreEntry{}, err
	}
	asset, err := a.download(ctx, stage, want)
	if err != nil {
		return bundle.CoreEntry{}, err
	}
	defer os.Remove(asset)
	if err := a.extract(asset, filepath.Join(stage, "extract-"+name)); err != nil {
		return bundle.CoreEntry{}, fmt.Errorf("extract: %w", err)
	}
	os.Remove(filepath.Join(stage, "extract-"+name))
	f, err := os.Open(asset)
	if err != nil {
		return bundle.CoreEntry{}, err
	}
	defer f.Close()
	if _, err := w.Add(a.URL, f); err != nil {
		return bundle.CoreEntry{}, err
	}
	return bundle.CoreEntry{Name: name, Version: spec.Version, Platform: platform, SHA256: want, AssetURL: a.URL, Manifest: manifest}, nil
}
