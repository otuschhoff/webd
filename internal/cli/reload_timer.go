package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var humanIntervalTokenRe = regexp.MustCompile(`([0-9]+)([dhms])`)

const (
	reloadTimerServiceName   = "webd-local-tls-update.service"
	reloadTimerUnitName      = "webd-local-tls-update.timer"
	reloadTimerServicePath   = "/etc/systemd/system/" + reloadTimerServiceName
	reloadTimerUnitPath      = "/etc/systemd/system/" + reloadTimerUnitName
	defaultReloadTimerPeriod = "1d"
)

func runReloadTimerAdd(out, progress io.Writer, interval string) error {
	if err := ensureReloadTimerRoot("add"); err != nil {
		return err
	}

	seconds, err := parseHumanInterval(interval)
	if err != nil {
		return fmt.Errorf("parse interval %q: %w", interval, err)
	}

	changed, err := installReloadTimer(seconds, false, reloadTimerServicePath, reloadTimerUnitPath, runSystemctl)
	if err != nil {
		return err
	}
	if !changed {
		if err := printCommandOutput(progress, "reload-timer unit files already exist; leaving definitions unchanged\n"); err != nil {
			return err
		}
	}
	if err := printCommandOutput(progress, "enabled and started %s\n", reloadTimerUnitName); err != nil {
		return err
	}

	return runReloadTimerShow(out)
}

func runReloadTimerModify(out, progress io.Writer, interval string) error {
	if err := ensureReloadTimerRoot("modify"); err != nil {
		return err
	}

	seconds, err := parseHumanInterval(interval)
	if err != nil {
		return fmt.Errorf("parse interval %q: %w", interval, err)
	}

	changed, err := installReloadTimer(seconds, true, reloadTimerServicePath, reloadTimerUnitPath, runSystemctl)
	if err != nil {
		return err
	}

	if changed {
		err = printCommandOutput(progress, "updated %s interval and restarted timer\n", reloadTimerUnitName)
	} else {
		err = printCommandOutput(progress, "timer %s already matches requested interval\n", reloadTimerUnitName)
	}
	if err != nil {
		return err
	}

	return runReloadTimerShow(out)
}

func installReloadTimer(seconds int64, modify bool, servicePath, timerPath string, systemctl func(...string) (string, error)) (bool, error) {
	if modify {
		if _, err := os.Lstat(timerPath); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, fmt.Errorf("timer %s is not installed; run `webctl reload-timer add` first", reloadTimerUnitName)
			}
			return false, fmt.Errorf("stat %s: %w", timerPath, err)
		}
	}
	files := make([]managedFile, 0, 2)
	for _, unit := range []managedFile{
		{path: servicePath, data: []byte(buildReloadTimerServiceUnit())},
		{path: timerPath, data: []byte(buildReloadTimerUnit(seconds))},
	} {
		file, err := planUnitFile(unit.path, string(unit.data), !modify)
		if err != nil {
			return false, err
		}
		if file != nil {
			files = append(files, *file)
		}
	}
	if err := installManagedTimer(files, reloadTimerUnitName, modify, systemctl); err != nil {
		return false, err
	}
	return len(files) != 0, nil
}

func runReloadTimerDelete(out io.Writer) error {
	if err := ensureReloadTimerRoot("delete"); err != nil {
		return err
	}
	removed, err := deleteManagedTimer(
		[]string{reloadTimerUnitPath, reloadTimerServicePath},
		reloadTimerUnitName,
		runSystemctl,
	)
	if err != nil {
		return err
	}
	if !removed {
		return printCommandOutput(out, "reload-timer files were already absent\n")
	}
	return printCommandOutput(out, "removed reload-timer unit files; systemd daemon-reload completed\n")
}

func runReloadTimerShow(w io.Writer) error {
	var report strings.Builder
	fmt.Fprintf(&report, "timer unit: %s\nservice unit: %s\n", reloadTimerUnitPath, reloadTimerServicePath)

	timerExists := fileExists(reloadTimerUnitPath)
	serviceExists := fileExists(reloadTimerServicePath)
	fmt.Fprintf(&report, "timer file exists: %t\nservice file exists: %t\n", timerExists, serviceExists)

	if timerExists {
		interval, err := configuredReloadTimerInterval(reloadTimerUnitPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(&report, "configured interval: %s\n", interval)
	}

	out, err := runSystemctl(
		"show",
		reloadTimerUnitName,
		"--property=LoadState",
		"--property=UnitFileState",
		"--property=ActiveState",
		"--property=SubState",
		"--property=NextElapseUSecRealtime",
		"--property=LastTriggerUSec",
	)
	if err != nil {
		if isUnitNotFoundError(err) {
			fmt.Fprintf(&report, "systemd status: unit %s not loaded\n", reloadTimerUnitName)
			return printCommandOutput(w, "%s", report.String())
		}
		return err
	}

	report.WriteString("systemd state:\n")
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fmt.Fprintf(&report, "  %s\n", trimmed)
	}

	return printCommandOutput(w, "%s", report.String())
}

func ensureReloadTimerRoot(action string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("reload-timer %s must be run as root because it manages systemd system units", action)
	}
	return nil
}

func ensureUnitFileIfAbsent(path, content string) (bool, error) {
	return installPlannedUnit(planUnitFile(path, content, true))
}

func writeUnitFileIfChanged(path, content string) (bool, error) {
	return installPlannedUnit(planUnitFile(path, content, false))
}

func installPlannedUnit(file *managedFile, err error) (bool, error) {
	if err != nil || file == nil {
		return false, err
	}
	if err := installManagedFiles([]managedFile{*file}, nil, nil); err != nil {
		return false, err
	}
	return true, nil
}

func planUnitFile(path, content string, onlyIfAbsent bool) (*managedFile, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return &managedFile{path: path, data: []byte(content), mode: 0o644, uid: os.Geteuid(), gid: os.Getegid(), createOnly: true}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat unit file %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("unit file %s is not a regular file", path)
	}
	if onlyIfAbsent {
		return nil, nil
	}
	existing, err := os.ReadFile(path) //nolint:gosec // The caller supplies a managed systemd unit path, checked above.
	if err != nil {
		return nil, fmt.Errorf("read unit file %s: %w", path, err)
	}
	if string(existing) == content && info.Mode().Perm() == 0o644 && hasManagedOwner(info, os.Geteuid(), os.Getegid()) {
		return nil, nil
	}
	return &managedFile{path: path, data: []byte(content), mode: 0o644, uid: os.Geteuid(), gid: os.Getegid(), expected: info}, nil
}

func configuredReloadTimerInterval(path string) (string, error) {
	file, err := os.Open(path) //nolint:gosec // Reads managed systemd timer unit path.
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "OnUnitActiveSec=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "OnUnitActiveSec=")), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("scan %s: %w", path, err)
	}

	return "", fmt.Errorf("timer file %s has no OnUnitActiveSec", path)
}

func buildReloadTimerServiceUnit() string {
	return fmt.Sprintf(`[Unit]
Description=Refresh staged local TLS materials for webd and trigger reload when certificates changed
Documentation=man:systemd.timer(5)

[Service]
Type=oneshot
User=root
Group=root
ExecStart=%s reload --only-local-tls
`, DefaultWebctlPath)
}

func buildReloadTimerUnit(intervalSeconds int64) string {
	return fmt.Sprintf(`[Unit]
Description=Periodic local TLS certificate/key update check for webd runtime staging and reload
Documentation=man:systemd.timer(5)

[Timer]
OnBootSec=5m
OnUnitActiveSec=%ds
Persistent=true
Unit=%s

[Install]
WantedBy=timers.target
`, intervalSeconds, reloadTimerServiceName)
}

func parseHumanInterval(input string) (int64, error) {
	value := strings.TrimSpace(strings.ToLower(input))
	if value == "" {
		return 0, fmt.Errorf("interval must not be empty")
	}

	if matches := humanIntervalTokenRe.FindAllStringSubmatchIndex(value, -1); len(matches) > 0 {
		return sumHumanIntervalTokens(value, matches)
	}

	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid interval; use values like 10m, 1h, 12h, 1d")
	}
	if d <= 0 {
		return 0, fmt.Errorf("interval must be > 0")
	}
	return int64(d / time.Second), nil
}

func sumHumanIntervalTokens(value string, matches [][]int) (int64, error) {
	consumed := 0
	var total int64
	for _, m := range matches {
		if m[0] != consumed {
			return 0, fmt.Errorf("invalid interval format")
		}
		amountStr := value[m[2]:m[3]]
		unit := value[m[4]:m[5]]
		consumed = m[1]

		amount, err := strconv.ParseInt(amountStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse interval amount %q: %w", amountStr, err)
		}
		if amount <= 0 {
			return 0, fmt.Errorf("interval components must be > 0")
		}

		mul, ok := humanIntervalUnitSeconds(unit)
		if !ok {
			return 0, fmt.Errorf("unsupported interval unit %q", unit)
		}
		if amount > (math.MaxInt64-total)/mul {
			return 0, fmt.Errorf("interval is too large")
		}
		total += amount * mul
	}

	if consumed != len(value) {
		return 0, fmt.Errorf("invalid interval format")
	}
	if total <= 0 {
		return 0, fmt.Errorf("interval must be > 0")
	}
	return total, nil
}

func humanIntervalUnitSeconds(unit string) (int64, bool) {
	switch unit {
	case "d":
		return 24 * 60 * 60, true
	case "h":
		return 60 * 60, true
	case "m":
		return 60, true
	case "s":
		return 1, true
	default:
		return 0, false
	}
}

func runSystemctl(args ...string) (string, error) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return "", fmt.Errorf("systemctl not found in PATH")
	}

	cmd := exec.Command("systemctl", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		trimmed := strings.TrimSpace(string(out))
		if trimmed == "" {
			trimmed = err.Error()
		}
		return "", fmt.Errorf("systemctl %s failed: %s", strings.Join(args, " "), trimmed)
	}

	return string(out), nil
}

func isUnitNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not found") || strings.Contains(msg, "no such file") || strings.Contains(msg, "not loaded")
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
