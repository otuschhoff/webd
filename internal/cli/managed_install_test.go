package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestManagedFilesStageFailureLeavesDestinationsAlone(t *testing.T) {
	t.Parallel()
	dir := cliTestDir(t)
	existing := filepath.Join(dir, "existing")
	writeCLITestFile(t, existing, "keep")
	bad := filepath.Join(dir, "cannot-replace-directory")
	if err := os.Mkdir(bad, 0o700); err != nil {
		t.Fatal(err)
	}
	files := []managedFile{
		{path: existing, mode: 0o644, uid: -1, gid: -1, data: []byte("replacement")},
		{path: bad, mode: 0o600, uid: -1, gid: -1, data: []byte("not published")},
	}
	err := installManagedFiles(files, func() error {
		t.Error("activation must not run after staging failure")
		return nil
	}, nil)
	assertCLIError(t, err, "not a regular file")
	assertCLITestFile(t, existing, "keep")
	assertNoManagedStages(t, dir)
}

func TestManagedFilesPublishFailureRestoresPriorInode(t *testing.T) {
	t.Parallel()
	dir := cliTestDir(t)
	existing, second := filepath.Join(dir, "existing"), filepath.Join(dir, "second")
	writeCLITestFile(t, existing, "original")
	original, err := os.Stat(existing)
	if err != nil {
		t.Fatal(err)
	}
	files := []managedFile{
		{path: existing, mode: 0o644, uid: os.Geteuid(), gid: os.Getegid(), data: []byte("replacement")},
		{path: second, mode: 0o600, uid: -1, gid: -1, data: []byte("not published")},
	}
	err = changeManagedFiles(files, func() error {
		return os.WriteFile(second, []byte("concurrent file"), 0o600)
	}, func() error {
		t.Error("activation must not run after publish failure")
		return nil
	}, nil)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("publish error = %v, want existing destination error", err)
	}
	restored, err := os.Stat(existing)
	if err != nil || !os.SameFile(original, restored) || restored.Mode() != original.Mode() {
		t.Fatalf("original metadata not restored: %v, %v", restored, err)
	}
	assertCLITestFile(t, existing, "original")
	assertCLITestFile(t, second, "concurrent file")
	assertNoManagedStages(t, dir)
}

func TestManagedFilesReportsRecoveryFailureAndKeepsOriginal(t *testing.T) {
	t.Parallel()
	dir := cliTestDir(t)
	path := filepath.Join(dir, "key")
	writeCLITestFile(t, path, "original")
	activationErr, recoveryErr := errors.New("activation error"), errors.New("recovery error")
	err := installManagedFiles([]managedFile{
		{path: path, mode: 0o640, uid: os.Geteuid(), gid: os.Getegid(), data: []byte("new key")},
	}, func() error {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o640 || !hasManagedOwner(info, os.Geteuid(), os.Getegid()) {
			t.Errorf("replacement has incorrect metadata: %v, %v", info, err)
		}
		assertCLITestFile(t, path, "new key")
		external := filepath.Join(dir, "external")
		if err := os.WriteFile(external, []byte("keep external"), 0o600); err != nil {
			return errors.Join(activationErr, err)
		}
		return errors.Join(activationErr, os.Rename(external, path))
	}, func() error {
		assertCLITestFile(t, path, "keep external")
		return recoveryErr
	})
	if !errors.Is(err, activationErr) || !errors.Is(err, recoveryErr) {
		t.Fatalf("install error did not contain both failures: %v", err)
	}
	assertCLIError(t, err, "original retained at")
	backups, err := filepath.Glob(filepath.Join(dir, ".webd-install-*", "previous"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("backup missing: %v, %v", backups, err)
	}
	assertCLITestFile(t, backups[0], "original")
}

func TestDeleteManagedTimerRestoresFilesAndRuntimeState(t *testing.T) {
	t.Parallel()

	const unit = "test-managed.timer"
	dir := cliTestDir(t)
	timer, service := filepath.Join(dir, unit), filepath.Join(dir, "test-managed.service")
	writeCLITestFile(t, timer, "timer")
	writeCLITestFile(t, service, "service")
	reloadErr := errors.New("daemon reload failed")
	calls := []string{}
	reloading := false
	run := func(args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		switch args[0] {
		case "show":
			return "LoadState=loaded\nUnitFileState=enabled-runtime\nActiveState=active\n", nil
		case "disable":
			assertCLITestFile(t, timer, "timer")
			assertCLITestFile(t, service, "service")
		case "daemon-reload":
			if !reloading {
				reloading = true
				for _, path := range []string{timer, service} {
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("%s still present before daemon-reload: %v", path, err)
					}
				}
				return "", reloadErr
			}
			assertCLITestFile(t, timer, "timer")
			assertCLITestFile(t, service, "service")
		}
		return "", nil
	}
	removed, err := deleteManagedTimer([]string{timer, service}, unit, run)
	if removed || !errors.Is(err, reloadErr) {
		t.Fatalf("deleteManagedTimer = %v, %v; want false, %v", removed, err, reloadErr)
	}
	want := []string{
		"show " + unit + " --property=LoadState,UnitFileState,ActiveState",
		"disable --now " + unit,
		"daemon-reload",
		"daemon-reload",
		"enable --runtime " + unit,
		"start " + unit,
	}
	if !slices.Equal(calls, want) {
		t.Errorf("systemctl calls = %q; want %q", calls, want)
	}
	assertNoManagedStages(t, dir)
}

func assertNoManagedStages(t *testing.T, dir string) {
	t.Helper()
	stages, err := filepath.Glob(filepath.Join(dir, ".webd-install-*"))
	if err != nil || len(stages) > 0 {
		t.Errorf("staging files left behind: %v, %v", stages, err)
	}
}
