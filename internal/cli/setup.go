package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"webd/internal/app"
)

const defaultConfigYAML = `
# Template examples
templates:
  handler:
    app1: https://localhost:3000
  ipv4:
    internal:
	- 10.10.2.0/24
	- 10.1.0.0/16

# Routes are matched by longest path first.
routes:
# Special API
- path: /api/
  handler: http://127.0.0.1:8080/api/v1/
  allowed_ipv4:
  - internal

# Default route for all other traffic.
- path: /
  handler: app1
`

const (
	webdMinUID = 500
	webdMaxUID = 999
)

// runSetup prepares the host for webd by creating accounts, fixing permissions,
// provisioning config, and updating the systemd unit.
func runSetup(out io.Writer, opts SetupOptions) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("setup must be run as root because it modifies /etc/passwd, /etc/group, file ownership/permissions, and systemd unit files")
	}

	if err := ensureSystemdVersionForUnit(ServiceUnitContent); err != nil {
		return err
	}
	unit, err := planSetupUnit(opts.ServicePath, ServiceUnitContent, opts.Force)
	if err != nil {
		return err
	}
	versionFiles, completionBinary, err := planVersionedInstall("/opt/webd")
	if err != nil {
		return err
	}
	completions, err := planWebctlShellCompletions(completionBinary)
	if err != nil {
		return err
	}
	profiles, err := planRootPath(DefaultWebctlPath)
	if err != nil {
		return err
	}
	tlsFiles, err := planTLSCertAndKey(opts.TLSCertPath, opts.TLSKeyPath)
	if err != nil {
		return err
	}
	accountFiles, gid, err := planSetupAccounts("/etc/passwd", "/etc/group")
	if err != nil {
		return err
	}
	config, err := planSetupConfig(DefaultConfigPath, gid)
	if err != nil {
		return err
	}

	files := versionFiles
	files = append(files, completions...)
	files = append(files, profiles...)
	files = append(files, tlsFiles...)
	if config != nil {
		files = append(files, *config)
	}
	files = append(files, accountFiles...)
	if unit != nil {
		files = append(files, *unit)
	}
	if err := validateSetupPaths(opts); err != nil {
		return err
	}
	return finishSetup(out, opts, files, gid, len(tlsFiles) != 0, unit != nil)
}

func finishSetup(out io.Writer, opts SetupOptions, files []managedFile, gid int, prepareTLS, reload bool) (result error) {
	etcDir, err := prepareSetupConfigDir(defaultEtcDir, gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, etcDir.file.Close()) }()
	if err := applySetup(opts, files, etcDir, prepareTLS, reload); err != nil {
		return err
	}
	return reportSetup(out, files, reload)
}

func applySetup(opts SetupOptions, files []managedFile, etcDir *setupConfigDir, prepareTLS, reload bool) error {
	if prepareTLS {
		if err := os.MkdirAll(filepath.Dir(opts.TLSCertPath), 0o755); err != nil { //nolint:gosec // Public certificates may be read by non-root consumers.
			return fmt.Errorf("create cert directory: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(opts.TLSKeyPath), 0o700); err != nil {
			return fmt.Errorf("create key directory: %w", err)
		}
	}
	var reloadAttempted bool
	return installManagedFiles(files, func() error {
		if err := validateServiceIdentity(defaultServiceUser, defaultServiceGroup, "tlskey"); err != nil {
			return err
		}
		if err := etcDir.apply(); err != nil {
			return err
		}
		if reload {
			reloadAttempted = true
			return daemonReload()
		}
		return nil
	}, func() error {
		err := etcDir.restore()
		if reloadAttempted {
			err = errors.Join(err, daemonReload())
		}
		return err
	})
}

func reportSetup(out io.Writer, files []managedFile, reloaded bool) error {
	for _, file := range files {
		if err := printCommandOutput(out, "updated %s\n", file.path); err != nil {
			return err
		}
	}
	var err error
	if reloaded {
		err = printCommandOutput(out, "systemd daemon-reload completed\n")
	} else {
		err = printCommandOutput(out, "systemd service file is already up-to-date\n")
	}
	if err != nil {
		return err
	}
	return printCommandOutput(out, "setup complete\n")
}

func validateSetupPaths(opts SetupOptions) error {
	// Reserve these paths even when an existing file needs no update.
	reserved := make(map[string]bool)
	for _, path := range []string{"/etc/passwd", "/etc/group", DefaultConfigPath, "/opt/webd/current"} {
		dest, err := managedDestination(path)
		if err != nil {
			return err
		}
		reserved[dest] = true
	}
	custom := []struct{ path, role string }{
		{path: opts.TLSCertPath, role: "tls certificate"},
		{path: opts.TLSKeyPath, role: "tls private key"},
		{path: opts.ServicePath, role: "systemd service"},
	}
	seen := make(map[string]string, len(custom))
	for _, dest := range custom {
		path, err := managedDestination(dest.path)
		if err != nil {
			return err
		}
		if prior, ok := seen[path]; ok {
			return fmt.Errorf("%s and %s share destination %s", prior, dest.role, path)
		}
		seen[path] = dest.role
		if reserved[path] {
			return fmt.Errorf("%s destination %s conflicts with a reserved managed path", dest.role, path)
		}
	}
	return nil
}

type shellCompletionTarget struct {
	shell string
	path  string
}

func planWebctlShellCompletions(webctlPath string) ([]managedFile, error) {
	targets := []shellCompletionTarget{
		{shell: "bash", path: "/usr/share/bash-completion/completions/webctl"},
		{shell: "zsh", path: "/usr/share/zsh/site-functions/_webctl"},
		{shell: "fish", path: "/usr/share/fish/vendor_completions.d/webctl.fish"},
		{shell: "tcsh", path: "/etc/profile.d/webctl.csh"},
	}

	files := make([]managedFile, 0, len(targets))
	for _, target := range targets {
		content, err := generateShellCompletion(webctlPath, target.shell)
		if err != nil {
			return nil, err
		}
		file, err := planUnitFile(target.path, content, false)
		if err != nil {
			return nil, err
		}
		if file != nil {
			files = append(files, *file)
		}
	}

	return files, nil
}

func planRootPath(webctlPath string) ([]managedFile, error) {
	if err := ensureWebctlSbinPath(webctlPath); err != nil {
		return nil, err
	}

	webctlDir := filepath.Clean(filepath.Dir(strings.TrimSpace(webctlPath)))
	if webctlDir == "." || webctlDir == "/" || webctlDir == "" {
		return nil, fmt.Errorf("invalid webctl path for PATH setup: %q", webctlPath)
	}

	shScriptPath := "/etc/profile.d/webctl-path.sh"
	shContent := fmt.Sprintf(`# Ensure root can run webctl from /opt/webd/current/sbin.
if [ "$(id -u)" -eq 0 ]; then
	case ":${PATH}:" in
		*:%s:*) ;;
		*) export PATH="${PATH}:%s" ;;
	esac
fi
`, webctlDir, webctlDir)

	cshScriptPath := "/etc/profile.d/webctl-path.csh"
	cshContent := fmt.Sprintf("# Ensure root can run webctl from /opt/webd/current/sbin.\nif ( \"`id -u`\" == \"0\" ) then\n\tif ( \"$?PATH\" ) then\n\t\tif ( \":${PATH}:\" !~ *\":%s:\"* ) setenv PATH \"${PATH}:%s\"\n\telse\n\t\tsetenv PATH \"%s\"\n\tendif\nendif\n", webctlDir, webctlDir, webctlDir)

	targets := []struct {
		path    string
		content string
	}{
		{path: shScriptPath, content: shContent},
		{path: cshScriptPath, content: cshContent},
	}

	files := make([]managedFile, 0, len(targets))
	for _, target := range targets {
		file, err := planUnitFile(target.path, target.content, false)
		if err != nil {
			return nil, err
		}
		if file != nil {
			files = append(files, *file)
		}
	}
	return files, nil
}

func planTLSCertAndKey(certPath, keyPath string) ([]managedFile, error) {
	certInfo, err := statSetupRegularFile(certPath)
	if err != nil {
		return nil, err
	}
	keyInfo, err := statSetupRegularFile(keyPath)
	if err != nil {
		return nil, err
	}
	if certInfo != nil && keyInfo != nil {
		if _, loadErr := tls.LoadX509KeyPair(certPath, keyPath); loadErr != nil {
			return nil, fmt.Errorf("validate existing tls certificate and key: %w", loadErr)
		}
		return nil, nil
	}
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "localhost"
	}

	cert, key, err := generateSelfSignedCert(hostname)
	if err != nil {
		return nil, fmt.Errorf("generate self-signed tls cert: %w", err)
	}
	return []managedFile{
		{path: certPath, data: cert, mode: 0o644, uid: os.Geteuid(), gid: os.Getegid(), createOnly: certInfo == nil, expected: certInfo},
		{path: keyPath, data: key, mode: 0o600, uid: os.Geteuid(), gid: os.Getegid(), createOnly: keyInfo == nil, expected: keyInfo},
	}, nil
}

func generateSelfSignedCert(hostname string) ([]byte, []byte, error) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ecdsa key: %w", err)
	}

	serialMax := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialMax)
	if err != nil {
		return nil, nil, fmt.Errorf("generate serial number: %w", err)
	}

	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hostname},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
		DNSNames: []string{
			hostname,
			"localhost",
		},
		IPAddresses: []net.IP{
			net.ParseIP("127.0.0.1"),
			net.ParseIP("::1"),
		},
	}
	if hostname != "localhost" {
		template.DNSNames = append(template.DNSNames, hostname)
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privKey.PublicKey, privKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal private key: %w", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

func ensureWebctlSbinPath(webctlPath string) error {
	clean := filepath.Clean(strings.TrimSpace(webctlPath))
	if clean == "" {
		return fmt.Errorf("webctl path is empty")
	}
	expectedSuffix := filepath.Join("sbin", "webctl")
	if !strings.HasSuffix(clean, expectedSuffix) {
		return fmt.Errorf("webctl path must point to sbin/webctl, got %q", clean)
	}
	return nil
}

func generateShellCompletion(webctlPath, shell string) (string, error) {
	cmd := exec.Command(webctlPath, "completion", shell) //nolint:gosec // Validated sbin/webctl executable with fixed completion subcommand.
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("generate %s completion using %s: %w: %s", shell, webctlPath, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func planSetupConfig(path string, gid int) (*managedFile, error) {
	info, err := statSetupRegularFile(path)
	if err != nil || info != nil {
		return nil, err
	}
	return &managedFile{path: path, data: []byte(defaultConfigYAML), mode: 0o640, uid: os.Geteuid(), gid: gid, createOnly: true}, nil
}

type setupConfigDir struct {
	file             *os.File
	uid, gid, newGID int
	mode             os.FileMode
	changed          bool
}

func prepareSetupConfigDir(path string, gid int) (*setupConfigDir, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if mkdirErr := os.Mkdir(path, 0o750); mkdirErr != nil {
			return nil, fmt.Errorf("create config directory %s: %w", path, mkdirErr)
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return nil, fmt.Errorf("stat config directory %s: %w", path, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok {
		return nil, fmt.Errorf("invalid config directory %s", path)
	}
	file, err := os.Open(path) //nolint:gosec // Setup opens the fixed config directory after checking it is a directory.
	if err != nil {
		return nil, fmt.Errorf("open config directory %s: %w", path, err)
	}
	return &setupConfigDir{file: file, uid: int(stat.Uid), gid: int(stat.Gid), mode: info.Mode(), newGID: gid}, nil
}

func (d *setupConfigDir) apply() error {
	d.changed = true
	if err := d.file.Chown(0, d.newGID); err != nil {
		return fmt.Errorf("set config directory ownership: %w", err)
	}
	if err := d.file.Chmod(0o750); err != nil {
		return fmt.Errorf("set config directory mode: %w", err)
	}
	return nil
}

func (d *setupConfigDir) restore() error {
	if !d.changed {
		return nil
	}
	return errors.Join(d.file.Chown(d.uid, d.gid), d.file.Chmod(d.mode))
}

func planSetupUnit(path, desired string, force bool) (*managedFile, error) {
	info, err := statSetupRegularFile(path)
	if err != nil {
		return nil, err
	}
	if info != nil && !force {
		existing, err := os.ReadFile(path) //nolint:gosec // Root setup reads its configured systemd unit after a regular-file check.
		if err != nil {
			return nil, fmt.Errorf("read systemd unit %s: %w", path, err)
		}
		if string(existing) != desired {
			return nil, fmt.Errorf("systemd unit %s differs from required defaults; rerun setup with --force to overwrite it", path)
		}
		if info.Mode().Perm() == 0o644 && hasManagedOwner(info, os.Geteuid(), os.Getegid()) {
			return nil, nil
		}
	}
	return &managedFile{
		path: path, data: []byte(desired), mode: 0o644, uid: os.Geteuid(), gid: os.Getegid(),
		createOnly: info == nil, expected: info,
	}, nil
}

var systemdVersionRe = regexp.MustCompile(`(?m)^systemd\s+([0-9]+)\b`)

func daemonReload() error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("systemctl not found in PATH; cannot run daemon-reload")
	}
	cmd := exec.Command("systemctl", "daemon-reload")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func ensureSystemdVersionForUnit(unitContent string) error {
	const requiredVersion = 233

	version, err := detectSystemdMajorVersion()
	if err != nil {
		return fmt.Errorf("check systemd version for service hardening directives: %w", err)
	}
	if version < requiredVersion {
		return fmt.Errorf("systemd version %d is too old for required service unit directives; need >= %d", version, requiredVersion)
	}
	return nil
}

func detectSystemdMajorVersion() (int, error) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return 0, fmt.Errorf("systemctl not found in PATH")
	}

	cmd := exec.Command("systemctl", "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("systemctl --version failed: %w: %s", err, strings.TrimSpace(string(out)))
	}

	// Expected output starts with something like: "systemd 252 (252.22-1-...)"
	m := systemdVersionRe.FindStringSubmatch(string(out))
	if len(m) != 2 {
		return 0, fmt.Errorf("could not parse systemd version from output: %q", strings.TrimSpace(string(out)))
	}

	v, convErr := strconv.Atoi(m[1])
	if convErr != nil {
		return 0, fmt.Errorf("parse systemd version %q: %w", m[1], convErr)
	}
	return v, nil
}

func planVersionedInstall(installRoot string) ([]managedFile, string, error) {
	versionDirName, err := buildVersionDirName()
	if err != nil {
		return nil, "", err
	}
	webctlSourcePath, webdSourcePath, err := resolveInstallSourceBinaries()
	if err != nil {
		return nil, "", err
	}
	return planVersionFiles(installRoot, versionDirName, webdSourcePath, webctlSourcePath)
}

func planVersionFiles(root, version, webdSource, webctlSource string) ([]managedFile, string, error) {
	if filepath.Base(version) != version || !looksLikeVersion(version) {
		return nil, "", fmt.Errorf("invalid install version %q", version)
	}
	versionDir := filepath.Join(root, version)
	selected, err := selectSetupVersion(root, versionDir)
	if err != nil {
		return nil, "", err
	}
	files := make([]managedFile, 0, 3)
	completionBinary := filepath.Join(selected, "sbin", "webctl")
	for _, entry := range []struct{ path, source string }{
		{path: filepath.Join(versionDir, "libexec", "webd"), source: webdSource},
		{path: filepath.Join(versionDir, "sbin", "webctl"), source: webctlSource},
	} {
		file, planErr := planInstallBinary(entry.path, entry.source)
		if planErr != nil {
			return nil, "", planErr
		}
		if file == nil {
			continue
		}
		files = append(files, *file)
		if entry.path == completionBinary {
			completionBinary = entry.source
		}
	}
	link, err := planCurrentVersionLink(root, selected)
	if err != nil {
		return nil, "", err
	}
	if link != nil {
		files = append(files, *link)
	}
	return files, completionBinary, nil
}

func selectSetupVersion(root, selected string) (string, error) {
	dirs, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read install root %s: %w", root, err)
	}
	for _, entry := range dirs {
		if !entry.IsDir() || !looksLikeVersion(entry.Name()) || entry.Name() <= filepath.Base(selected) {
			continue
		}
		// A partial or interrupted install must not become current.
		dir := filepath.Join(root, entry.Name())
		if isInstalledExecutable(filepath.Join(dir, "libexec", "webd")) &&
			isInstalledExecutable(filepath.Join(dir, "sbin", "webctl")) {
			selected = dir
		}
	}
	return selected, nil
}

func planInstallBinary(path, source string) (*managedFile, error) {
	info, err := statSetupRegularFile(path)
	if err != nil {
		return nil, err
	}
	if info != nil {
		if info.Mode().Perm()&0o100 == 0 || info.Size() == 0 {
			return nil, fmt.Errorf("installed binary %s is empty or not executable", path)
		}
		return nil, nil
	}
	sourceInfo, err := os.Stat(source)
	if err != nil {
		return nil, fmt.Errorf("stat installation binary %s: %w", source, err)
	}
	if !sourceInfo.Mode().IsRegular() || sourceInfo.Mode().Perm()&0o100 == 0 || sourceInfo.Size() == 0 {
		return nil, fmt.Errorf("installation source %s is not a nonempty executable file", source)
	}
	data, err := os.ReadFile(source) //nolint:gosec // Root setup stages the validated executable from its installation source.
	if err != nil {
		return nil, fmt.Errorf("read installation binary %s: %w", source, err)
	}
	return &managedFile{
		path: path, data: data, mode: 0o755, uid: os.Geteuid(), gid: os.Getegid(), createOnly: true,
	}, nil
}

func planCurrentVersionLink(root, selected string) (*managedFile, error) {
	link := filepath.Join(root, "current")
	info, err := os.Lstat(link)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat current symlink %s: %w", link, err)
	}
	if info != nil {
		target, readErr := os.Readlink(link)
		if readErr != nil {
			return nil, fmt.Errorf("read current symlink %s: %w", link, readErr)
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(root, target)
		}
		if filepath.Clean(target) == selected {
			return nil, nil
		}
	}
	return &managedFile{
		path: link, linkTarget: filepath.Base(selected), createOnly: info == nil, expected: info,
	}, nil
}

func isInstalledExecutable(path string) bool {
	info, err := statSetupRegularFile(path)
	return err == nil && info != nil && info.Mode().Perm()&0o100 != 0 && info.Size() > 0
}

func statSetupRegularFile(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return info, nil
}

func resolveInstallSourceBinaries() (string, string, error) {
	currentExecPath, err := os.Executable()
	if err != nil {
		return "", "", fmt.Errorf("resolve current executable: %w", err)
	}
	if resolvedExecPath, err := filepath.EvalSymlinks(currentExecPath); err == nil {
		currentExecPath = resolvedExecPath
	}

	execDir := filepath.Dir(currentExecPath)
	webctlSourcePath := currentExecPath
	if filepath.Base(webctlSourcePath) != "webctl" {
		candidate := filepath.Join(execDir, "webctl")
		if _, err := os.Stat(candidate); err == nil {
			webctlSourcePath = candidate
		}
	}

	if _, err := os.Stat(webctlSourcePath); err != nil {
		return "", "", fmt.Errorf("locate webctl binary %s: %w", webctlSourcePath, err)
	}

	webdCandidates := []string{
		filepath.Join(execDir, "webd"),
		filepath.Join(filepath.Dir(execDir), "libexec", "webd"),
	}
	for _, candidate := range webdCandidates {
		if _, err := os.Stat(candidate); err == nil {
			return webctlSourcePath, candidate, nil
		}
	}

	return "", "", fmt.Errorf("locate webd binary near webctl failed (checked %s and %s)", webdCandidates[0], webdCandidates[1])
}

func buildVersionDirName() (string, error) {
	vs := app.VersionString()
	if vs == "" || vs == app.Version {
		return "", fmt.Errorf("application build metadata (BuildTime/CommitSHA) is not set; cannot manage versioned install path")
	}
	return strings.TrimPrefix(vs, "v"), nil
}

func looksLikeVersion(name string) bool {
	// Expected: <semver>-<YYYYMMDD>-<hhmmss>.<commitSha>
	// e.g. 0.1.1-20260319-143022.abc1234
	parts := strings.SplitN(name, "-", 3)
	if len(parts) != 3 {
		return false
	}
	semver, date, timesha := parts[0], parts[1], parts[2]
	if semver == "" || date == "" || timesha == "" {
		return false
	}
	for _, r := range semver {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	if _, err := time.Parse("20060102", date); err != nil {
		return false
	}
	dotIdx := strings.IndexByte(timesha, '.')
	if dotIdx < 0 || dotIdx == len(timesha)-1 {
		return false
	}
	_, err := time.Parse("150405", timesha[:dotIdx])
	return err == nil
}

func planSetupAccounts(passwdPath, groupPath string) ([]managedFile, int, error) {
	passwd, err := readSetupAccountFile(passwdPath, 7)
	if err != nil {
		return nil, 0, err
	}
	groups, err := readSetupAccountFile(groupPath, 4)
	if err != nil {
		return nil, 0, err
	}
	gid, err := groups.ensureGroup(defaultServiceGroup)
	if err != nil {
		return nil, 0, err
	}
	if err := passwd.ensureUser(defaultServiceUser, gid); err != nil {
		return nil, 0, err
	}
	if _, err := groups.ensureGroup("tlskey"); err != nil {
		return nil, 0, err
	}
	tlsIndex := groups.indices["tlskey"]
	fields := strings.Split(groups.lines[tlsIndex], ":")
	members := strings.FieldsFunc(fields[3], func(r rune) bool { return r == ',' })
	if !slices.Contains(members, defaultServiceUser) {
		members = append(members, defaultServiceUser)
		slices.Sort(members)
		fields[3] = strings.Join(members, ",")
		groups.lines[tlsIndex] = strings.Join(fields, ":")
		groups.changed = true
	}
	files := make([]managedFile, 0, 2)
	// Publish group IDs before the passwd entry that may reference them.
	for _, file := range []*setupAccountFile{groups, passwd} {
		if file.changed {
			file.dest.data = []byte(strings.Join(file.lines, "\n") + "\n")
			files = append(files, file.dest)
		}
	}
	return files, gid, nil
}

type setupAccountFile struct {
	dest    managedFile
	lines   []string
	indices map[string]int
	ids     map[int]struct{}
	changed bool
}

func readSetupAccountFile(path string, fieldCount int) (*setupAccountFile, error) {
	info, err := statSetupRegularFile(path)
	if err != nil {
		return nil, err
	}
	if info == nil {
		return nil, fmt.Errorf("account database %s is missing", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("cannot determine ownership of %s", path)
	}
	data, err := os.ReadFile(path) //nolint:gosec // Setup reads the fixed passwd/group databases after a regular-file check.
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	db := &setupAccountFile{
		dest:    managedFile{path: path, mode: info.Mode(), uid: int(stat.Uid), gid: int(stat.Gid), expected: info, keepLabel: true},
		lines:   strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"),
		indices: make(map[string]int),
		ids:     make(map[int]struct{}),
	}
	if err := db.indexAccounts(path, fieldCount); err != nil {
		return nil, err
	}
	return db, nil
}

func (db *setupAccountFile) indexAccounts(path string, fieldCount int) error {
	for i, line := range db.lines {
		fields := strings.Split(line, ":")
		isManaged := isManagedSetupAccount(fields[0])
		if len(fields) != fieldCount {
			if isManaged {
				return fmt.Errorf("invalid managed account %q in %s", fields[0], path)
			}
			continue
		}
		id, err := strconv.Atoi(fields[2])
		if err != nil || id < 0 {
			if isManaged {
				return fmt.Errorf("invalid managed account id for %q in %s", fields[0], path)
			}
			continue
		}
		db.ids[id] = struct{}{}
		if _, seen := db.indices[fields[0]]; !seen {
			db.indices[fields[0]] = i
		} else if isManaged {
			return fmt.Errorf("duplicate managed account %q in %s", fields[0], path)
		}
	}
	return nil
}

func isManagedSetupAccount(name string) bool {
	return name == defaultServiceUser || name == defaultServiceGroup || name == "tlskey"
}

func (db *setupAccountFile) ensureGroup(name string) (int, error) {
	if i, ok := db.indices[name]; ok {
		gid, err := strconv.Atoi(strings.Split(db.lines[i], ":")[2])
		if err != nil {
			return 0, fmt.Errorf("parse gid for %s: %w", name, err)
		}
		return gid, nil
	}
	gid, err := db.allocateID()
	if err != nil {
		return 0, err
	}
	db.append(name, fmt.Sprintf("%s:x:%d:", name, gid))
	return gid, nil
}

func (db *setupAccountFile) ensureUser(name string, gid int) error {
	if i, ok := db.indices[name]; ok {
		return db.ensureExistingUser(i, name, gid)
	}
	uid, err := db.allocateID()
	if err != nil {
		return err
	}
	db.append(name, fmt.Sprintf("%s:x:%d:%d::/nonexistent:/usr/sbin/nologin", name, uid, gid))
	return nil
}

func (db *setupAccountFile) ensureExistingUser(index int, name string, gid int) error {
	fields := strings.Split(db.lines[index], ":")
	if fields[3] != strconv.Itoa(gid) {
		return fmt.Errorf("service user %s primary gid=%s does not match expected gid=%d", name, fields[3], gid)
	}
	uid, err := strconv.Atoi(fields[2])
	if err != nil {
		return fmt.Errorf("parse uid for %s: %w", name, err)
	}
	if uid >= webdMinUID && uid <= webdMaxUID {
		return nil
	}
	uid, err = db.allocateID()
	if err != nil {
		return err
	}
	fields[2] = strconv.Itoa(uid)
	db.lines[index] = strings.Join(fields, ":")
	db.changed = true
	return nil
}

func (db *setupAccountFile) append(name, line string) {
	db.indices[name] = len(db.lines)
	db.lines = append(db.lines, line)
	db.changed = true
}

func (db *setupAccountFile) allocateID() (int, error) {
	id, err := nextAvailableSystemID(db.ids, webdMinUID, webdMaxUID)
	if err != nil {
		return 0, err
	}
	db.ids[id] = struct{}{}
	return id, nil
}

func validateServiceIdentity(userName, primaryGroupName, tlsGroupName string) error {
	u, err := user.Lookup(userName)
	if err != nil {
		return fmt.Errorf("lookup service user %s: %w", userName, err)
	}
	if u.Username != userName {
		return fmt.Errorf("service user lookup returned unexpected username %q", u.Username)
	}
	if u.Gid == "" {
		return fmt.Errorf("service user %s has empty primary gid", userName)
	}

	g, err := user.LookupGroup(primaryGroupName)
	if err != nil {
		return fmt.Errorf("lookup primary group %s: %w", primaryGroupName, err)
	}
	if u.Gid != g.Gid {
		return fmt.Errorf("service user %s primary gid=%s does not match group %s gid=%s", userName, u.Gid, primaryGroupName, g.Gid)
	}

	groupIDs, err := u.GroupIds()
	if err != nil {
		return fmt.Errorf("lookup service user %s supplementary groups: %w", userName, err)
	}
	tlsGroup, err := user.LookupGroup(tlsGroupName)
	if err != nil {
		return fmt.Errorf("lookup tls group %s: %w", tlsGroupName, err)
	}
	for _, groupID := range groupIDs {
		if groupID == tlsGroup.Gid {
			return nil
		}
	}
	return fmt.Errorf("service user %s is not a member of group %s (gid=%s)", userName, tlsGroupName, tlsGroup.Gid)
}

func nextAvailableSystemID(used map[int]struct{}, minID, maxID int) (int, error) {
	for candidate := minID; candidate <= maxID; candidate++ {
		if _, exists := used[candidate]; !exists {
			return candidate, nil
		}
	}
	return 0, fmt.Errorf("no available system id in range %d-%d", minID, maxID)
}
