package cli

import (
	"os"
	"path/filepath"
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
		assertCLIError(t, err, "read unit file")
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() {
			t.Fatalf("unit destination no longer a directory: %v, %v", info, err)
		}
	})
}
