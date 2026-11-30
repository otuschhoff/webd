//go:build linux && integration

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdVerifiesGeneratedTimerUnits(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, timerUnit, serviceUnit, timer, service string
	}{
		{
			name: "reload", timerUnit: reloadTimerUnitName, serviceUnit: reloadTimerServiceName,
			timer: buildReloadTimerUnit(3600), service: buildReloadTimerServiceUnit(),
		},
		{
			name: "daily acme", timerUnit: letsEncryptTimerUnitName, serviceUnit: letsEncryptTimerServiceName,
			timer: buildLetsEncryptTimerUnit(86400), service: buildLetsEncryptTimerServiceUnit("/etc/webd/renew config.json"),
		},
		{
			name: "elapsed acme", timerUnit: letsEncryptTimerUnitName, serviceUnit: letsEncryptTimerServiceName,
			timer: buildLetsEncryptTimerUnit(604800), service: buildLetsEncryptTimerServiceUnit("/etc/webd/renew config.json"),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			timer, service := filepath.Join(dir, tt.timerUnit), filepath.Join(dir, tt.serviceUnit)
			for path, content := range map[string]string{
				timer: tt.timer, service: strings.ReplaceAll(tt.service, DefaultWebctlPath, "/bin/true"),
			} {
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			//nolint:gosec // Both filenames are generated in this test's temporary directory.
			cmd := exec.CommandContext(t.Context(), "systemd-analyze", "verify", "--man=no", timer, service)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("systemd verify: %v\n%s", err, output)
			}
		})
	}
}
