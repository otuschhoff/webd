package cli

import (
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
			}
			changed, err := ensureSystemdUnit(path, desired, tt.force)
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
