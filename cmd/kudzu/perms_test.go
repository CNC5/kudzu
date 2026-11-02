package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSkeletonConfigIsLoopbackAndPrivate(t *testing.T) {
	if strings.Contains(skeletonConfig, "0.0.0.0") {
		t.Fatal("skeleton config must not bind a wildcard address")
	}
	dest := filepath.Join(t.TempDir(), "etc", "config.yaml")
	if err := writeSkeletonConfig(dest); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dest); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", st.Mode().Perm())
	}
}
