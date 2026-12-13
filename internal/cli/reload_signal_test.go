package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"webd/internal/app"
)

func TestSignalReloadTargetsReportsFailureAtOneBoundary(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name        string
		pids        []int
		wantFailure bool
	}{
		{name: "all fail", pids: []int{1, 2}, wantFailure: true},
		{name: "partial success", pids: []int{1, 2, 3}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var diagnostics bytes.Buffer
			logs := &app.LoggerSet{Ops: log.New(io.Discard, "", 0), Error: log.New(&diagnostics, "", 0)}
			err := signalReloadTargets(tt.pids, logs, fakeReloadSignal)
			if tt.wantFailure {
				if !errors.Is(err, syscall.ESRCH) || !errors.Is(err, syscall.EPERM) || diagnostics.Len() != 0 {
					t.Fatalf("error = %v, diagnostics = %q; want both causes returned only", err, diagnostics.String())
				}
				return
			}
			if err != nil || !strings.Contains(diagnostics.String(), "pid=1") || !strings.Contains(diagnostics.String(), "pid=2") {
				t.Fatalf("error = %v, diagnostics = %q; want both failed pids logged only", err, diagnostics.String())
			}
		})
	}
}

func fakeReloadSignal(pid int, signal syscall.Signal) error {
	if signal != syscall.SIGHUP {
		return syscall.EINVAL
	}
	switch pid {
	case 1:
		return syscall.ESRCH
	case 2:
		return syscall.EPERM
	default:
		return nil
	}
}

func TestFindHTTPSDPIDsVerifiesUIDAndExecutable(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	webdBin := filepath.Join(dir, "webd")
	otherBin := filepath.Join(dir, "other")
	if err := os.WriteFile(webdBin, []byte("bin"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherBin, []byte("bin"), 0o600); err != nil {
		t.Fatal(err)
	}

	procRoot := filepath.Join(dir, "proc")
	writeProc := func(pid, comm string, uid int, exe string) {
		t.Helper()
		pdir := filepath.Join(procRoot, pid)
		if err := os.MkdirAll(pdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, "comm"), []byte(comm+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n", comm, uid, uid, uid, uid)
		if err := os.WriteFile(filepath.Join(pdir, "status"), []byte(status), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(exe, filepath.Join(pdir, "exe")); err != nil {
			t.Fatal(err)
		}
	}

	writeProc("1001", "webd", 999, webdBin)
	writeProc("1002", "webd", 1000, webdBin) // wrong UID
	writeProc("1003", "webd", 999, otherBin) // wrong executable
	writeProc("1004", "other", 999, webdBin) // wrong comm

	got, err := findHTTPSDPIDs(procRoot, 999, webdBin)
	if err != nil {
		t.Fatalf("findHTTPSDPIDs() error = %v", err)
	}
	if !slices.Equal(got, []int{1001}) {
		t.Fatalf("findHTTPSDPIDs() = %v, want [1001]", got)
	}
}

func TestFilterPIDsBoundToPortsReturnsOnlyPortOwners(t *testing.T) {
	t.Parallel()

	procRoot := t.TempDir()
	addSocket := func(pid int, fdName, inode string) {
		t.Helper()
		fdDir := filepath.Join(procRoot, strconv.Itoa(pid), "fd")
		if err := os.MkdirAll(fdDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("socket:["+inode+"]", filepath.Join(fdDir, fdName)); err != nil {
			t.Fatal(err)
		}
	}

	addSocket(200, "3", "111")
	addSocket(200, "4", "222")
	addSocket(201, "3", "111") // only HTTP, not HTTPS
	addSocket(202, "3", "999") // unrelated socket

	lookup := func(port int) (map[string]struct{}, error) {
		switch port {
		case 80:
			return map[string]struct{}{"111": {}}, nil
		case 443:
			return map[string]struct{}{"222": {}}, nil
		default:
			return nil, nil
		}
	}

	got, err := filterPIDsBoundToPorts(procRoot, ":80", ":443", []int{200, 201, 202}, lookup)
	if err != nil {
		t.Fatalf("filterPIDsBoundToPorts() error = %v", err)
	}
	if !slices.Equal(got, []int{200}) {
		t.Fatalf("filterPIDsBoundToPorts() = %v, want [200]", got)
	}
}

func TestEnsureOwnedDirAndWriteFileAtomicRejectSymlinks(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	realDir := filepath.Join(dir, "real-dir")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(dir, "dir-link")
	if err := os.Symlink(realDir, dirLink); err != nil {
		t.Fatal(err)
	}
	if err := ensureOwnedDir(dirLink, -1, -1); err == nil {
		t.Fatal("ensureOwnedDir() succeeded on symlink; want error")
	}

	targetFile := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(targetFile, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileLink := filepath.Join(dir, "file-link")
	if err := os.Symlink(targetFile, fileLink); err != nil {
		t.Fatal(err)
	}
	if _, err := writeFileAtomicOwned(fileLink, []byte("overwritten"), 0o640, -1, -1); err == nil {
		t.Fatal("writeFileAtomicOwned() succeeded on symlink destination; want error")
	}
	got, err := os.ReadFile(targetFile) //nolint:gosec // Reads private test temp file created above.
	if err != nil || string(got) != "original" {
		t.Fatalf("symlink target modified: got %q, err=%v", string(got), err)
	}

	regular := filepath.Join(dir, "regular.txt")
	changed, err := writeFileAtomicOwned(regular, []byte("hello"), 0o640, -1, -1)
	if err != nil || !changed {
		t.Fatalf("first writeFileAtomicOwned() = (%v, %v), want (true, nil)", changed, err)
	}
	changed, err = writeFileAtomicOwned(regular, []byte("hello"), 0o640, -1, -1)
	if err != nil || changed {
		t.Fatalf("idempotent writeFileAtomicOwned() = (%v, %v), want (false, nil)", changed, err)
	}
}
