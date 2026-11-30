package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureSystemdUnit(t *testing.T) {
	t.Parallel()

	const desired = "[Service]\nType=oneshot\n"
	const custom = "[Service]\nType=simple\n"
	for _, tt := range []struct {
		name     string
		existing string
		force    bool
		changed  bool
		wantErr  string
		want     string
	}{
		{name: "create", changed: true, want: desired},
		{name: "identical", existing: desired, want: desired},
		{name: "preserve custom", existing: custom, wantErr: "--force", want: custom},
		{name: "replace custom with force", existing: custom, force: true, changed: true, want: desired},
		{name: "force rewrites identical", existing: desired, force: true, changed: true, want: desired},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(cliTestDir(t), "webd.service")
			if tt.existing != "" {
				writeCLITestFile(t, path, tt.existing)
				if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // Match the systemd unit mode for idempotence tests.
					t.Fatal(err)
				}
			}
			changed, err := installPlannedUnit(planSetupUnit(path, desired, tt.force))
			if tt.wantErr != "" {
				assertCLIError(t, err, tt.wantErr)
			} else if err != nil {
				t.Fatal(err)
			}
			if changed != tt.changed {
				t.Errorf("changed = %t, want %t", changed, tt.changed)
			}
			assertCLITestFile(t, path, tt.want)
		})
	}
}

func TestPlanSetupAccountsRollbackAndPreservesOtherEntries(t *testing.T) {
	t.Parallel()
	dir := cliTestDir(t)
	passwd, group := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	const oldPasswd = "# retained\nroot:x:0:0:root:/root:/bin/sh\n"
	const oldGroup = "root:x:0:\nadmin:preserved:501:bob\n"
	writeCLITestFile(t, passwd, oldPasswd)
	writeCLITestFile(t, group, oldGroup)
	files, gid, err := planSetupAccounts(passwd, group)
	if err != nil || len(files) != 2 || gid != 500 {
		t.Fatalf("plan = %v, %d, %v", files, gid, err)
	}
	assertCLITestFile(t, passwd, oldPasswd)
	assertCLITestFile(t, group, oldGroup)

	failure := errors.New("simulated systemd reload failure")
	err = installManagedFiles(files, func() error {
		assertCLITestFile(t, passwd, oldPasswd+"webd:x:500:500::/nonexistent:/usr/sbin/nologin\n")
		assertCLITestFile(t, group, oldGroup+"webd:x:500:\ntlskey:x:502:webd\n")
		return failure
	}, nil)
	if !errors.Is(err, failure) {
		t.Fatalf("expected activation error, got %v", err)
	}
	assertCLITestFile(t, passwd, oldPasswd)
	assertCLITestFile(t, group, oldGroup)
	if err := installManagedFiles(files, nil, nil); err != nil {
		t.Fatal(err)
	}
	if files, _, err := planSetupAccounts(passwd, group); err != nil || len(files) != 0 {
		t.Fatalf("repeated plan = %v, %v", files, err)
	}
}

func TestPlanSetupAccountsRejectsMismatchedPrimaryGroup(t *testing.T) {
	t.Parallel()
	dir := cliTestDir(t)
	passwd, group := filepath.Join(dir, "passwd"), filepath.Join(dir, "group")
	const oldPasswd = "webd:x:1000:10::/nonexistent:/usr/sbin/nologin\n" //nolint:gosec // Synthetic passwd row with a placeholder, not a credential.
	const oldGroup = "root:x:0:\n"
	writeCLITestFile(t, passwd, oldPasswd)
	writeCLITestFile(t, group, oldGroup)
	_, _, err := planSetupAccounts(passwd, group)
	assertCLIError(t, err, "primary gid")
	assertCLITestFile(t, passwd, oldPasswd)
	assertCLITestFile(t, group, oldGroup)
}

func TestPlanVersionFilesDoesNotActivateIncompleteUpgrade(t *testing.T) {
	t.Parallel()
	dir := cliTestDir(t)
	src := filepath.Join(dir, "source")
	writeCLITestFile(t, src, "example binary")
	if err := os.Chmod(src, 0o700); err != nil { //nolint:gosec // The fixture must be executable to simulate an install binary.
		t.Fatal(err)
	}
	const older = "0.1.1-20260101-000000.abc"
	const current = "0.1.1-20260102-000000.def"
	const partial = "0.1.1-20260103-000000.ghi"
	if err := os.Mkdir(filepath.Join(dir, partial), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "current")
	if err := os.Symlink(older, link); err != nil {
		t.Fatal(err)
	}
	files, completion, err := planVersionFiles(dir, current, src, src)
	if err != nil || completion != src {
		t.Fatalf("version file planning = %q, %v", completion, err)
	}
	activationErr := errors.New("rollback current symlink")
	if err := installManagedFiles(files, func() error {
		if got, err := os.Readlink(link); err != nil || got != current {
			t.Errorf("published current link = %q, %v", got, err)
		}
		return activationErr
	}, nil); !errors.Is(err, activationErr) {
		t.Fatalf("install error = %v", err)
	}
	if got, err := os.Readlink(link); err != nil || got != older {
		t.Errorf("restored current link = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, current, "sbin", "webctl")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("binary still visible after rollback: %v", err)
	}
}

func TestDaemonReloadCommand(t *testing.T) {
	for _, tt := range []struct {
		name    string
		script  string
		wantErr string
	}{
		{name: "missing systemctl", wantErr: "not found in PATH"},
		{name: "success", script: "exit 0"},
		{name: "failure includes command output", script: "echo 'fake reload failure' >&2; exit 1", wantErr: "fake reload failure"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := cliTestDir(t)
			abs, err := filepath.Abs(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", abs) // Never delegate to a host executable.
			if tt.script != "" {
				script := "#!/bin/sh\n[ \"$#\" = 1 ] && [ \"$1\" = daemon-reload ] || exit 99\n" + tt.script + "\n"
				fakePath := filepath.Join(dir, "systemctl")
				if err := os.WriteFile(fakePath, []byte(script), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(fakePath, 0o700); err != nil { //nolint:gosec // The private fixture needs owner execute permission.
					t.Fatal(err)
				}
			}
			if err := daemonReload(); tt.wantErr != "" {
				assertCLIError(t, err, tt.wantErr)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func assertCLITestFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path) //nolint:gosec // Callers supply files inside their private temporary fixture directories.
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s contents = %q, want %q", path, got, want)
	}
}
