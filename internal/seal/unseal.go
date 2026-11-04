package seal

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

// Unseal removes every seal recorded in dataDir's state file. For each bridge the
// order is "close first, then un-seal": the bridge address is flushed and the
// device taken down (and deleted if kudzu created it) before the rules that
// protect it go away, so it is never reachable unsealed. An entry is dropped from
// the state file only once its teardown fully succeeded.
func Unseal(ctx context.Context, dataDir string) error { return unseal(ctx, dataDir, execRunner{}) }

func unseal(ctx context.Context, dataDir string, r Runner) error {
	path := StatePath(dataDir)
	st, err := loadState(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if len(st.Entries) == 0 {
		return fmt.Errorf("nothing to unseal: no seals recorded in %s", path)
	}
	var errs []error
	for _, e := range st.Entries {
		s := newWithRunner(e.spec(), dataDir, r)
		if err := s.teardown(ctx, e); err != nil {
			errs = append(errs, fmt.Errorf("bridge %s: %w", e.Bridge, err))
			continue
		}
		if err := removeEntry(path, e.Bridge); err != nil {
			errs = append(errs, err)
			continue
		}
		slog.Info("unsealed", "bridge", e.Bridge, "table", e.Table)
	}
	return errors.Join(errs...)
}

func (s *Seal) teardown(ctx context.Context, e Entry) error {
	b := e.Bridge
	// 1. close the bridge
	if _, err := s.run.Run(ctx, "", "ip", "link", "show", "dev", b); err == nil {
		if out, err := s.run.Run(ctx, "", "ip", "addr", "flush", "dev", b); err != nil {
			return fmt.Errorf("ip addr flush: %w: %s", err, strings.TrimSpace(out))
		}
		if out, err := s.run.Run(ctx, "", "ip", "link", "set", b, "down"); err != nil {
			return fmt.Errorf("ip link set down: %w: %s", err, strings.TrimSpace(out))
		}
		if e.CreatedBridge {
			if out, err := s.run.Run(ctx, "", "ip", "link", "delete", b, "type", "bridge"); err != nil {
				return fmt.Errorf("ip link delete: %w: %s", err, strings.TrimSpace(out))
			}
		}
	}
	// 2. routing and Docker rules
	s.removeRouting(ctx)
	// 3. the nft table last
	name := s.spec.TableName()
	if _, err := s.run.Run(ctx, "", "nft", "list", "table", "inet", name); err == nil {
		if out, err := s.run.Run(ctx, "", "nft", "delete", "table", "inet", name); err != nil {
			return fmt.Errorf("nft delete table: %w: %s", err, strings.TrimSpace(out))
		}
	}
	return nil
}
