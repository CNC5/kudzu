package netutil

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
)

// IP runs `ip <args...>` and returns an error carrying the trimmed command
// output on failure. It is the single place kudzu shells out to iproute2.
func IP(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %v: %w: %s", args, err, bytes.TrimSpace(out))
	}
	return nil
}
