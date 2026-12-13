package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"webd/internal/app"
)

const secondsPerDay = 24 * 60 * 60

var letsEncryptDurationTokenRe = regexp.MustCompile(`([0-9]+)(min|m|w|d|h|s)`)

const (
	letsEncryptTimerServiceName        = "webd-letsencrypt-renew.service"
	letsEncryptTimerUnitName           = "webd-letsencrypt-renew.timer"
	letsEncryptTimerServicePath        = defaultSystemdUnitDir + letsEncryptTimerServiceName
	letsEncryptTimerUnitPath           = defaultSystemdUnitDir + letsEncryptTimerUnitName
	letsEncryptTimerConfigPath         = defaultEtcDir + "/letsencrypt-timer.json"
	defaultLetsEncryptTimerInterval    = "1d"
	defaultLetsEncryptTimerRenewBefore = "10d"
)

// LetsEncryptTimerOptions controls setup of the periodic certificate renewal check.
type LetsEncryptTimerOptions struct {
	Interval    string
	RenewBefore string
	ConfigFile  string
	LetsEncrypt LetsEncryptOptions
}

type letsEncryptTimerConfig struct {
	Interval    string            `json:"interval"`
	RenewBefore string            `json:"renew_before"`
	LetsEncrypt LetsEncryptConfig `json:"letsencrypt"`
}

// LetsEncryptConfig stores the serialized ACME issuance and reload settings for the renewal timer.
type LetsEncryptConfig struct {
	Host         string  `json:"host"`
	Email        string  `json:"email"`
	DirectoryURL string  `json:"directory_url"`
	ChallengeDir string  `json:"challenge_dir"`
	CertPath     string  `json:"cert_path"`
	KeyPath      string  `json:"key_path"`
	Deploy       bool    `json:"deploy"`
	NoPostfixACL bool    `json:"no_postfix_acl,omitempty"`
	Reload       Options `json:"reload"`
}

func defaultLetsEncryptTimerOptions() LetsEncryptTimerOptions {
	return LetsEncryptTimerOptions{
		Interval:    defaultLetsEncryptTimerInterval,
		RenewBefore: defaultLetsEncryptTimerRenewBefore,
		ConfigFile:  letsEncryptTimerConfigPath,
		LetsEncrypt: defaultLetsEncryptOptions(),
	}
}

func runLetsEncryptTimerAdd(out io.Writer, opts LetsEncryptTimerOptions) error {
	return configureLetsEncryptTimer(out, opts, true)
}

func runLetsEncryptTimerModify(out io.Writer, opts LetsEncryptTimerOptions) error {
	return configureLetsEncryptTimer(out, opts, false)
}

func configureLetsEncryptTimer(out io.Writer, opts LetsEncryptTimerOptions, add bool) error {
	action := "modify"
	if add {
		action = "add"
	}
	if err := ensureLetsEncryptTimerRoot(action); err != nil {
		return err
	}
	target := acmeTimerInstall{timer: letsEncryptTimerUnitPath, service: letsEncryptTimerServicePath, systemctl: runSystemctl}
	if err := target.install(opts, add); err != nil {
		return err
	}
	if err := printCommandOutput(out, "systemd daemon-reload completed\n"); err != nil {
		return err
	}
	message := "updated %s configuration and restarted timer\n"
	if add {
		message = "enabled and started %s\n"
	}
	if err := printCommandOutput(out, message, letsEncryptTimerUnitName); err != nil {
		return err
	}
	return runLetsEncryptTimerList(out)
}

type acmeTimerInstall struct {
	timer, service string
	systemctl      func(...string) (string, error)
}

func (t acmeTimerInstall) install(opts LetsEncryptTimerOptions, add bool) error {
	cfg := letsEncryptTimerConfigFromOptions(opts)
	if err := validateLetsEncryptTimerConfig(cfg); err != nil {
		return err
	}
	interval, err := parseLetsEncryptTimerDuration(cfg.Interval)
	if err != nil {
		return fmt.Errorf("parse interval %q: %w", cfg.Interval, err)
	}
	if opts.ConfigFile == "" || strings.ContainsAny(opts.ConfigFile, "\x00\r\n\t") {
		return errors.New("invalid timer config path")
	}
	configPath, err := filepath.Abs(opts.ConfigFile)
	if err != nil {
		return fmt.Errorf("resolve timer config path: %w", err)
	}
	if !add {
		if _, statErr := os.Lstat(t.timer); statErr != nil {
			return fmt.Errorf("inspect installed timer (run letsencrypt-timer add first if absent): %w", statErr)
		}
	}
	body, err := marshalLetsEncryptTimerConfig(cfg)
	if err != nil {
		return err
	}
	files := []managedFile{
		{path: configPath, data: body, mode: 0o640, uid: -1, gid: -1, createOnly: add},
		{path: t.service, data: []byte(buildLetsEncryptTimerServiceUnit(configPath)), mode: 0o644, uid: -1, gid: -1, createOnly: add},
		{path: t.timer, data: []byte(buildLetsEncryptTimerUnit(int64(interval / time.Second))), mode: 0o644, uid: -1, gid: -1, createOnly: add},
	}
	return installManagedTimer(files, letsEncryptTimerUnitName, !add, t.systemctl)
}

func runLetsEncryptTimerDelete(out io.Writer) error {
	if err := ensureLetsEncryptTimerRoot("delete"); err != nil {
		return err
	}

	paths := []string{letsEncryptTimerUnitPath, letsEncryptTimerServicePath, letsEncryptTimerConfigPath}
	removed, err := deleteManagedTimer(paths, letsEncryptTimerUnitName, runSystemctl)
	if err != nil {
		return err
	}
	if removed {
		return printCommandOutput(out, "letsencrypt-timer files removed; systemd daemon-reload completed\n")
	}
	return printCommandOutput(out, "letsencrypt-timer files were already absent\n")
}

func runLetsEncryptTimerList(out io.Writer) error {
	var report strings.Builder
	fmt.Fprintf(&report, "timer unit: %s\n", letsEncryptTimerUnitPath)
	fmt.Fprintf(&report, "service unit: %s\n", letsEncryptTimerServicePath)
	fmt.Fprintf(&report, "config file: %s\n", letsEncryptTimerConfigPath)

	timerExists := fileExists(letsEncryptTimerUnitPath)
	serviceExists := fileExists(letsEncryptTimerServicePath)
	configExists := fileExists(letsEncryptTimerConfigPath)
	fmt.Fprintf(&report, "timer file exists: %t\n", timerExists)
	fmt.Fprintf(&report, "service file exists: %t\n", serviceExists)
	fmt.Fprintf(&report, "config file exists: %t\n", configExists)

	if timerExists {
		interval, err := configuredACMETimerInterval(letsEncryptTimerUnitPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(&report, "configured interval: %s\n", interval)
	}

	if configExists {
		cfg, err := loadLetsEncryptTimerConfig(letsEncryptTimerConfigPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(&report, "renew-before threshold: %s\n", cfg.RenewBefore)
		fmt.Fprintf(&report, "letsencrypt host: %s\n", displayValue(cfg.LetsEncrypt.Host, "(auto local FQDN)"))
		fmt.Fprintf(&report, "letsencrypt email: %s\n", displayValue(cfg.LetsEncrypt.Email, "(auto it@<domain>)"))
		fmt.Fprintf(&report, "letsencrypt directory-url: %s\n", cfg.LetsEncrypt.DirectoryURL)
		fmt.Fprintf(&report, "letsencrypt challenge-dir: %s\n", cfg.LetsEncrypt.ChallengeDir)
		fmt.Fprintf(&report, "letsencrypt cert-path: %s\n", cfg.LetsEncrypt.CertPath)
		fmt.Fprintf(&report, "letsencrypt key-path: %s\n", cfg.LetsEncrypt.KeyPath)
		fmt.Fprintf(&report, "letsencrypt deploy: %t\n", cfg.LetsEncrypt.Deploy)
		fmt.Fprintf(&report, "letsencrypt skip postfix acl: %t\n", cfg.LetsEncrypt.NoPostfixACL)
		fmt.Fprintf(&report, "reload config source: %s\n", cfg.LetsEncrypt.Reload.ConfigSource)
		fmt.Fprintf(&report, "reload http-addr: %s\n", cfg.LetsEncrypt.Reload.HTTPAddr)
		fmt.Fprintf(&report, "reload https-addr: %s\n", cfg.LetsEncrypt.Reload.HTTPSAddr)
		fmt.Fprintf(&report, "reload tls-cert dest: %s\n", cfg.LetsEncrypt.Reload.TLSCertDest)
		fmt.Fprintf(&report, "reload tls-key dest: %s\n", cfg.LetsEncrypt.Reload.TLSKeyDest)
		fmt.Fprintf(&report, "reload run-user: %s\n", cfg.LetsEncrypt.Reload.RunUser)
	}

	status, err := runSystemctl(
		"show",
		letsEncryptTimerUnitName,
		"--property=LoadState",
		"--property=UnitFileState",
		"--property=ActiveState",
		"--property=SubState",
		"--property=NextElapseUSecRealtime",
		"--property=NextElapseUSecMonotonic",
		"--property=LastTriggerUSec",
	)
	if err != nil {
		if isUnitNotFoundError(err) {
			fmt.Fprintf(&report, "systemd status: unit %s not loaded\n", letsEncryptTimerUnitName)
			return printCommandOutput(out, "%s", report.String())
		}
		return err
	}

	report.WriteString("systemd state:\n")
	for _, line := range strings.Split(strings.TrimSpace(status), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fmt.Fprintf(&report, "  %s\n", trimmed)
	}

	return printCommandOutput(out, "%s", report.String())
}

func runLetsEncryptTimerRun(out, logOut io.Writer, configPath string) error {
	if err := ensureLetsEncryptTimerRoot("run"); err != nil {
		return err
	}

	cfg, err := loadLetsEncryptTimerConfig(configPath)
	if err != nil {
		return err
	}

	threshold, err := parseLetsEncryptTimerDuration(cfg.RenewBefore)
	if err != nil {
		return fmt.Errorf("parse renew-before %q: %w", cfg.RenewBefore, err)
	}

	host := strings.TrimSpace(cfg.LetsEncrypt.Host)
	if host == "" {
		host, err = localFQDN()
		if err != nil {
			return fmt.Errorf("resolve local fqdn: %w", err)
		}
	}
	checkCertPath := strings.TrimSpace(cfg.LetsEncrypt.CertPath)
	if checkCertPath == "" {
		checkCertPath = defaultLetsEncryptActiveCertPath(host)
	}

	notAfter, err := readLeafCertificateNotAfter(checkCertPath)
	if err == nil {
		remaining := time.Until(notAfter)
		if remaining > threshold {
			return printCommandOutput(out, "certificate at %s is valid until %s (%s remaining); threshold %s not reached\n",
				checkCertPath, notAfter.UTC().Format(time.RFC3339), remaining.Round(time.Second), threshold.Round(time.Second))
		}
		err = printCommandOutput(out, "certificate at %s expires at %s (%s remaining), threshold is %s; requesting renewal\n",
			checkCertPath, notAfter.UTC().Format(time.RFC3339), remaining.Round(time.Second), threshold.Round(time.Second))
	} else {
		err = printCommandOutput(out, "could not read existing certificate at %s (%v); requesting renewal\n", checkCertPath, err)
	}
	if err != nil {
		return err
	}
	return runLetsEncrypt(logOut, cfg.LetsEncrypt.options())
}

func configuredACMETimerInterval(path string) (string, error) {
	//nolint:gosec // This reads the installed timer unit at the managed systemd path.
	content, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read timer unit %s: %w", path, err)
	}
	for line := range strings.SplitSeq(string(content), "\n") {
		if strings.TrimSpace(line) == "OnCalendar=daily" {
			return "daily", nil
		}
	}
	return configuredReloadTimerInterval(path)
}

func ensureLetsEncryptTimerRoot(action string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("letsencrypt-timer %s must be run as root because it manages systemd system units and TLS paths", action)
	}
	return nil
}

func letsEncryptTimerConfigFromOptions(opts LetsEncryptTimerOptions) letsEncryptTimerConfig {
	return letsEncryptTimerConfig{
		Interval:    strings.TrimSpace(opts.Interval),
		RenewBefore: strings.TrimSpace(opts.RenewBefore),
		LetsEncrypt: LetsEncryptConfig{
			Host:         strings.TrimSpace(opts.LetsEncrypt.Host),
			Email:        strings.TrimSpace(opts.LetsEncrypt.Email),
			DirectoryURL: strings.TrimSpace(opts.LetsEncrypt.DirectoryURL),
			ChallengeDir: strings.TrimSpace(opts.LetsEncrypt.ChallengeDir),
			CertPath:     strings.TrimSpace(opts.LetsEncrypt.CertPath),
			KeyPath:      strings.TrimSpace(opts.LetsEncrypt.KeyPath),
			Deploy:       opts.LetsEncrypt.Deploy,
			NoPostfixACL: opts.LetsEncrypt.NoPostfixACL,
			Reload:       opts.LetsEncrypt.Reload,
		},
	}
}

func (cfg LetsEncryptConfig) options() LetsEncryptOptions {
	return LetsEncryptOptions(cfg)
}

func validateLetsEncryptTimerConfig(cfg letsEncryptTimerConfig) error {
	if _, err := parseLetsEncryptTimerDuration(cfg.Interval); err != nil {
		return fmt.Errorf("parse interval %q: %w", cfg.Interval, err)
	}
	if _, err := parseLetsEncryptTimerDuration(cfg.RenewBefore); err != nil {
		return fmt.Errorf("parse renew-before %q: %w", cfg.RenewBefore, err)
	}
	return validateLetsEncryptOptions(cfg.LetsEncrypt.options())
}

func marshalLetsEncryptTimerConfig(cfg letsEncryptTimerConfig) ([]byte, error) {
	body, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal letsencrypt timer config: %w", err)
	}
	return append(body, '\n'), nil
}

func writeLetsEncryptTimerConfig(path string, cfg letsEncryptTimerConfig, allowReplace bool) (bool, error) {
	body, err := marshalLetsEncryptTimerConfig(cfg)
	if err != nil {
		return false, err
	}
	if !allowReplace {
		if _, statErr := os.Stat(path); statErr == nil {
			return false, fmt.Errorf("config %s already exists", path)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return false, fmt.Errorf("stat %s: %w", path, statErr)
		}
	}

	if err = os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return false, fmt.Errorf("create config directory for %s: %w", path, err)
	}
	changed, err := writeFileAtomic(path, body, 0o640)
	if err != nil {
		return false, fmt.Errorf("write letsencrypt timer config %s: %w", path, err)
	}
	return changed, nil
}

func loadLetsEncryptTimerConfig(path string) (letsEncryptTimerConfig, error) {
	var cfg letsEncryptTimerConfig

	content, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(content, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}

	if strings.TrimSpace(cfg.RenewBefore) == "" {
		cfg.RenewBefore = defaultLetsEncryptTimerRenewBefore
	}
	if strings.TrimSpace(cfg.Interval) == "" {
		cfg.Interval = defaultLetsEncryptTimerInterval
	}
	if strings.TrimSpace(cfg.LetsEncrypt.DirectoryURL) == "" {
		cfg.LetsEncrypt.DirectoryURL = defaultLetsEncryptOptions().DirectoryURL
	}
	if strings.TrimSpace(cfg.LetsEncrypt.ChallengeDir) == "" {
		cfg.LetsEncrypt.ChallengeDir = defaultLetsEncryptOptions().ChallengeDir
	}
	if cfg.LetsEncrypt.Reload == (Options{}) {
		cfg.LetsEncrypt.Reload = defaultLetsEncryptOptions().Reload
	}

	if err := validateLetsEncryptTimerConfig(cfg); err != nil {
		return cfg, fmt.Errorf("validate %s: %w", path, err)
	}
	return cfg, nil
}

func buildLetsEncryptTimerServiceUnit(configPath string) string {
	return fmt.Sprintf(`[Unit]
Description=Renew Let's Encrypt certificate for webd when the configured expiry threshold is reached
Documentation=man:systemd.timer(5)

[Service]
Type=oneshot
User=root
Group=root
ExecStart=%s letsencrypt-timer run --config-file %s
`, DefaultWebctlPath, quoteSystemdArgument(configPath))
}

func quoteSystemdArgument(arg string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(arg) + `"`
}

func buildLetsEncryptTimerUnit(intervalSeconds int64) string {
	schedule := "OnCalendar=daily\nPersistent=true"
	if intervalSeconds != secondsPerDay {
		schedule = fmt.Sprintf("OnActiveSec=%ds\nOnUnitActiveSec=%ds", intervalSeconds, intervalSeconds)
	}
	return fmt.Sprintf(`[Unit]
Description=Periodic Let's Encrypt renewal threshold check for webd
Documentation=man:systemd.timer(5)

[Timer]
%s
Unit=%s

[Install]
WantedBy=timers.target
`, schedule, letsEncryptTimerServiceName)
}

func parseLetsEncryptTimerDuration(input string) (time.Duration, error) {
	value := strings.TrimSpace(strings.ToLower(input))
	if value == "" {
		return 0, fmt.Errorf("duration must not be empty")
	}

	matches := letsEncryptDurationTokenRe.FindAllStringSubmatchIndex(value, -1)
	if len(matches) == 0 {
		return 0, fmt.Errorf("invalid duration; use values like 10d, 1w, 2m, 12h, 30min")
	}

	consumed := 0
	var total time.Duration
	for _, m := range matches {
		if m[0] != consumed {
			return 0, fmt.Errorf("invalid duration format")
		}
		amountStr := value[m[2]:m[3]]
		unit := value[m[4]:m[5]]
		consumed = m[1]

		amount, err := strconv.ParseInt(amountStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse duration amount %q: %w", amountStr, err)
		}
		if amount <= 0 {
			return 0, fmt.Errorf("duration components must be > 0")
		}

		var mul time.Duration
		switch unit {
		case "m":
			mul = 30 * 24 * time.Hour
		case "w":
			mul = 7 * 24 * time.Hour
		case "d":
			mul = 24 * time.Hour
		case "h":
			mul = time.Hour
		case "min":
			mul = time.Minute
		case "s":
			mul = time.Second
		default:
			return 0, fmt.Errorf("unsupported unit %q", unit)
		}

		if amount > int64((time.Duration(math.MaxInt64)-total)/mul) {
			return 0, fmt.Errorf("duration is too large")
		}
		total += time.Duration(amount) * mul
	}

	if consumed != len(value) {
		return 0, fmt.Errorf("invalid duration format")
	}
	if total <= 0 {
		return 0, fmt.Errorf("duration must be > 0")
	}
	return total, nil
}

func readLeafCertificateNotAfter(certPath string) (time.Time, error) {
	content, err := os.ReadFile(certPath) //nolint:gosec // Operator-configured TLS certificate path.
	if err != nil {
		return time.Time{}, fmt.Errorf("read cert %s: %w", certPath, err)
	}
	certs, err := app.ParseCertificatesFromPEM(content)
	if err != nil {
		if errors.Is(err, app.ErrNoPEMCertificates) {
			return time.Time{}, fmt.Errorf("no PEM certificate found in %s: %w", certPath, err)
		}
		return time.Time{}, fmt.Errorf("parse cert %s: %w", certPath, err)
	}
	return certs[0].NotAfter, nil
}

func displayValue(value, fallback string) string {
	v := strings.TrimSpace(value)
	if v == "" {
		return fallback
	}
	return v
}

func defaultLetsEncryptActiveCertPath(host string) string {
	fqdn := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if fqdn == "" {
		return DefaultTLSSourceCertPath
	}
	return filepath.Join(filepath.Dir(DefaultTLSSourceCertPath), fqdn+".crt")
}
