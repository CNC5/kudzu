// Package fsutil holds small filesystem helpers shared across packages.
package fsutil

import "os"

// WriteFileAtomic writes data to path via a temp file in the same directory and a
// rename, so readers never observe a partial file. The file is created with the
// given permissions (callers holding secrets pass 0o600).
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
