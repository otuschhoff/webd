package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReloadTimerUnitFiles(t *testing.T) {
	t.Parallel()

	t.Run("preserve existing service", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(cliTestDir(t), "units", "reload.service")
		const custom = "[Service]\nType=oneshot\nExecStart=/example/custom\n"
		if changed, err := ensureUnitFileIfAbsent(path, custom); err != nil || !changed {
			t.Fatalf("create service = %t, %v; want a successful write", changed, err)
		}
		if changed, err := ensureUnitFileIfAbsent(path, buildReloadTimerServiceUnit()); err != nil || changed {
			t.Fatalf("ensure existing service = %t, %v; want no write", changed, err)
		}
		assertCLITestFile(t, path, custom)
	})

	t.Run("create and replace timer interval", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(cliTestDir(t), "units", "reload.timer")
		for _, step := range []struct {
			seconds int64
			want    string
			changed bool
		}{
			{seconds: 600, want: "600s", changed: true},
			{seconds: 3600, want: "3600s", changed: true},
			{seconds: 3600, want: "3600s"},
		} {
			changed, err := writeUnitFileIfChanged(path, buildReloadTimerUnit(step.seconds))
			if err != nil || changed != step.changed {
				t.Fatalf("write %ds = %t, %v; want changed=%t", step.seconds, changed, err, step.changed)
			}
			interval, err := configuredReloadTimerInterval(path)
			if err != nil || interval != step.want {
				t.Fatalf("configured interval = %q, %v; want %q", interval, err, step.want)
			}
		}
	})

	t.Run("blocked parent remains unchanged after write failure", func(t *testing.T) {
		t.Parallel()
		parent := filepath.Join(cliTestDir(t), "units")
		writeCLITestFile(t, parent, "not a directory")
		path := filepath.Join(parent, "reload.timer")
		changed, err := writeUnitFileIfChanged(path, buildReloadTimerUnit(600))
		if changed || err == nil {
			t.Errorf("write under non-directory = %t, %v; want an error without a write", changed, err)
		}
		assertCLITestFile(t, parent, "not a directory")
	})

	t.Run("directory cannot be read as a unit file", func(t *testing.T) {
		t.Parallel()
		path := cliTestDir(t)
		changed, err := writeUnitFileIfChanged(path, buildReloadTimerUnit(600))
		if changed {
			t.Error("directory unexpectedly reported as changed")
		}
		assertCLIError(t, err, "not a regular file")
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() {
			t.Fatalf("unit destination no longer a directory: %v, %v", info, err)
		}
	})
}

func TestInstallReloadTimerRecoversActivation(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name        string
		modify      bool
		state       string
		failCommand string
		want        []string
	}{
		{
			name: "fresh add with enable failure", failCommand: "enable",
			state: "LoadState=not-found\nUnitFileState=\nActiveState=inactive\n",
			want:  []string{"show", "daemon-reload", "enable", "disable", "stop", "daemon-reload"},
		},
		{
			name: "modify with restart failure", modify: true, failCommand: "restart",
			state: "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\n",
			want:  []string{"show", "daemon-reload", "enable", "restart", "daemon-reload", "restart"},
		},
		{
			name: "modify with reload failure", modify: true, failCommand: "daemon-reload",
			state: "LoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n",
			want:  []string{"show", "daemon-reload", "daemon-reload"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := cliTestDir(t)
			service, timer := filepath.Join(dir, "x.service"), filepath.Join(dir, "x.timer")
			if tt.modify {
				writeCLITestFile(t, service, "old service")
				writeCLITestFile(t, timer, "old timer")
			}
			fail := errors.New("fake " + tt.failCommand + " failure")
			calls := []string{}
			failed := false
			run := func(args ...string) (string, error) {
				calls = append(calls, args[0])
				if args[0] == "show" {
					return tt.state, nil
				}
				if args[0] == tt.failCommand && !failed {
					failed = true
					if data, err := os.ReadFile(timer); err != nil || !strings.Contains(string(data), "600s") { //nolint:gosec // Timer is a test-owned fixture.
						t.Errorf("timer was not published before activation: %q, %v", data, err)
					}
					return "", fail
				}
				return "", nil
			}
			if _, err := installReloadTimer(600, tt.modify, service, timer, run); !errors.Is(err, fail) {
				t.Fatalf("install error = %v, want %v", err, fail)
			}
			if !slices.Equal(calls, tt.want) {
				t.Errorf("systemctl calls = %v, want %v", calls, tt.want)
			}
			if tt.modify {
				assertCLITestFile(t, service, "old service")
				assertCLITestFile(t, timer, "old timer")
				return
			}
			for _, path := range []string{service, timer} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("new %s was not cleaned up: %v", path, err)
				}
			}
		})
	}
}
