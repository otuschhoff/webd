//go:build !linux || !cgo

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPostfixACLStubDoesNotRequirePaths(t *testing.T) {
	t.Parallel()
	// Linux+cgo uses libacl and resolves the host's postfix identity. Effective
	// permissions need a separate lane with a disposable identity and filesystem.
	dir := filepath.Join(cliTestDir(t), "missing")
	key := filepath.Join(dir, "tls.key")
	for range 2 {
		if err := setPostfixDirACL(dir); err != nil {
			t.Fatal(err)
		}
		if err := setPostfixKeyACL(key); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stub touched the missing path: stat error = %v", err)
	}
}
