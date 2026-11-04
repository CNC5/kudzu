package seal

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"kudzu/internal/fsutil"
)

// Entry records one sealed bridge so `kudzu unseal` can find and remove it even
// after the config that created it has changed.
type Entry struct {
	Bridge        string `json:"bridge"`
	Tun           string `json:"tun"`
	Table         int    `json:"table"`
	CreatedBridge bool   `json:"created_bridge,omitempty"`
}

func (e Entry) spec() Spec { return Spec{Bridge: e.Bridge, Tun: e.Tun, Table: e.Table} }

type stateFile struct {
	Entries []Entry `json:"entries"`
}

// StatePath is where the seal state lives for a data dir.
func StatePath(dataDir string) string { return filepath.Join(dataDir, "seal-state.json") }

func loadState(path string) (stateFile, error) {
	var st stateFile
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(data, &st)
}

func saveState(path string, st stateFile) error {
	if len(st.Entries) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, data, 0o600)
}

// upsertEntry records e, replacing any entry for the same bridge. CreatedBridge
// is sticky: a restart finds the bridge already existing, but kudzu still owns
// it. It returns the entry it replaced, if any.
func upsertEntry(path string, e Entry) (prev *Entry, err error) {
	st, err := loadState(path)
	if err != nil {
		return nil, err
	}
	for i, old := range st.Entries {
		if old.Bridge != e.Bridge {
			continue
		}
		o := old
		prev = &o
		e.CreatedBridge = e.CreatedBridge || old.CreatedBridge
		st.Entries[i] = e
		return prev, saveState(path, st)
	}
	st.Entries = append(st.Entries, e)
	return nil, saveState(path, st)
}

func removeEntry(path, bridge string) error {
	st, err := loadState(path)
	if err != nil {
		return err
	}
	kept := st.Entries[:0]
	for _, e := range st.Entries {
		if e.Bridge != bridge {
			kept = append(kept, e)
		}
	}
	st.Entries = kept
	return saveState(path, st)
}
