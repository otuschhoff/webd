package cli

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"webd/internal/app"
	"webd/internal/server"
)

// Options controls root helper behavior for staging runtime TLS artifacts and
// signaling running webd processes.
type Options struct {
	HTTPAddr      string
	HTTPSAddr     string
	RunUser       string
	Force         bool
	OnlyLocalTLS  bool
	ConfigSource  string
	ConfigDest    string
	TLSCertSource string
	TLSKeySource  string
	TLSCertDest   string
	TLSKeyDest    string
	PrepareOnly   bool
}

// DefaultOptions returns defaults for the reload helper workflow.
func DefaultOptions() Options {
	return Options{
		HTTPAddr:      DefaultHTTPAddr,
		HTTPSAddr:     DefaultHTTPSAddr,
		RunUser:       DefaultRunUser,
		Force:         false,
		OnlyLocalTLS:  false,
		ConfigSource:  DefaultConfigPath,
		ConfigDest:    DefaultRuntimeConfigPath,
		TLSCertSource: DefaultTLSSourceCertPath,
		TLSKeySource:  DefaultTLSSourceKeyPath,
		TLSCertDest:   DefaultRuntimeTLSCertPath,
		TLSKeyDest:    DefaultRuntimeTLSKeyPath,
		PrepareOnly:   false,
	}
}

// Run locates running webd processes and sends them SIGHUP for in-place reload.
func Run(opts Options) error {
	return runReload(os.Stderr, opts)
}

func runReload(logOut io.Writer, opts Options) error {
	logs, err := app.NewForCommandWithOutput("webctl", false, logOut)
	if err != nil {
		return fmt.Errorf("setup syslog loggers: %w", err)
	}
	defer func() {
		_ = logs.Close()
	}()
	opsLog := logs.Ops

	if os.Geteuid() != 0 {
		return fmt.Errorf("reload helper must run as root because it stages TLS artifacts under /run and updates ownership")
	}

	runUID, runGID, err := lookupRunUser(opts.RunUser)
	if err != nil {
		return fmt.Errorf("resolve reload user %q: %w", opts.RunUser, err)
	}

	if err = validateRunTLSDirs(opts); err != nil {
		return fmt.Errorf("validate reload runtime directory: %w", err)
	}
	if err = ensureRuntimeTLSDir(opts, runGID); err != nil {
		return fmt.Errorf("prepare reload runtime directory: %w", err)
	}

	if _, err = findReloadTargets(opts, runUID); err != nil {
		return fmt.Errorf("select processes for reload: %w", err)
	}

	artifactsChanged, err := stageReloadArtifacts(opts, runUID, runGID, opsLog)
	if err != nil {
		return fmt.Errorf("stage reload artifacts: %w", err)
	}

	if !artifactsChanged && !opts.Force {
		opsLog.Printf("no runtime artifact changes detected; skipping reload")
		return nil
	}
	if !artifactsChanged {
		opsLog.Printf("no runtime artifact changes detected; forcing reload due to --force")
	}

	if opts.PrepareOnly {
		opsLog.Printf("prepare-only mode complete")
		return nil
	}

	pids, err := findReloadTargets(opts, runUID)
	if err != nil {
		return fmt.Errorf("re-verify processes for reload: %w", err)
	}

	return signalReloadTargets(pids, logs, syscall.Kill)
}

func stageReloadArtifacts(opts Options, runUID, runGID int, opsLog interface{ Printf(string, ...any) }) (bool, error) {
	if opts.OnlyLocalTLS {
		changed, err := stageOnlyLocalTLSArtifacts(opts, runUID, runGID)
		if err != nil {
			return false, err
		}
		opsLog.Printf("staged runtime tls artifacts cert=%s key=%s owner=%s mode=only-local-tls", opts.TLSCertDest, opts.TLSKeyDest, opts.RunUser)
		return changed, nil
	}
	changed, err := stageTLSArtifacts(opts, runUID, runGID)
	if err != nil {
		return false, err
	}
	opsLog.Printf("staged runtime artifacts config=%s cert=%s key=%s owner=%s", opts.ConfigDest, opts.TLSCertDest, opts.TLSKeyDest, opts.RunUser)
	return changed, nil
}

func findReloadTargets(opts Options, runUID int) ([]int, error) {
	if opts.PrepareOnly {
		return nil, nil
	}
	pids, err := findHTTPSDPIDs("/proc", runUID, DefaultBinaryPath)
	if err != nil {
		return nil, fmt.Errorf("discover reload targets: %w", err)
	}
	if len(pids) == 0 {
		return nil, fmt.Errorf("no running webd process found for uid=%d", runUID)
	}
	targets, err := filterPIDsBoundToPorts("/proc", opts.HTTPAddr, opts.HTTPSAddr, pids, listeningInodesForPort)
	if err != nil {
		return nil, fmt.Errorf("validate reload target ports: %w", err)
	}
	return targets, nil
}

func signalReloadTargets(pids []int, logs *app.LoggerSet, signal func(int, syscall.Signal) error) error {
	sent := 0
	var failures error
	for _, pid := range pids {
		if err := signal(pid, syscall.SIGHUP); err != nil {
			failures = errors.Join(failures, fmt.Errorf("send SIGHUP to pid=%d: %w", pid, err))
			continue
		}
		sent++
		logs.Ops.Printf("sent SIGHUP to pid=%d", pid)
	}

	if sent == 0 {
		if failures != nil {
			return fmt.Errorf("could not signal any running webd process: %w", failures)
		}
		return errors.New("could not signal any running webd process")
	}
	if failures != nil {
		logs.Error.Printf("reload completed with signal failures: %v", failures)
	}
	return nil
}

func validateRunTLSDirs(opts Options) error {
	certDir := filepath.Clean(filepath.Dir(opts.TLSCertDest))
	keyDir := filepath.Clean(filepath.Dir(opts.TLSKeyDest))
	configDir := filepath.Clean(filepath.Dir(opts.ConfigDest))
	if certDir != keyDir {
		return fmt.Errorf("runtime TLS destinations must share one directory: cert dir=%s key dir=%s", certDir, keyDir)
	}
	if certDir != configDir {
		return fmt.Errorf("runtime config and TLS destinations must share one directory: config dir=%s tls dir=%s", configDir, certDir)
	}
	if !strings.HasPrefix(certDir, "/run/") {
		return fmt.Errorf("runtime TLS directory must be under /run: %s", certDir)
	}
	return nil
}

const (
	runtimeDirMode         = 0o750
	tlsBackendProbeTimeout = 5 * time.Second
)

func ensureRuntimeTLSDir(opts Options, gid int) error {
	runtimeDir := filepath.Clean(filepath.Dir(opts.TLSCertDest))
	if runtimeDir != filepath.Clean(filepath.Dir(opts.TLSKeyDest)) {
		return fmt.Errorf("runtime TLS destinations must share one directory")
	}
	if runtimeDir != filepath.Clean(filepath.Dir(opts.ConfigDest)) {
		return fmt.Errorf("runtime config and TLS destinations must share one directory")
	}

	if err := ensureOwnedDir(runtimeDir, 0, gid); err != nil {
		return fmt.Errorf("prepare runtime TLS directory %s: %w", runtimeDir, err)
	}

	return nil
}

func ensureOwnedDir(path string, uid, gid int) error {
	clean := filepath.Clean(path)
	if err := os.MkdirAll(clean, runtimeDirMode); err != nil {
		return fmt.Errorf("create directory %s: %w", clean, err)
	}
	dir, err := os.OpenFile(clean, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open directory %s without following symlinks: %w", clean, err)
	}
	var opErr error
	if uid >= 0 || gid >= 0 {
		opErr = dir.Chown(uid, gid)
	}
	if opErr == nil {
		opErr = dir.Chmod(runtimeDirMode)
	}
	return errors.Join(opErr, dir.Close())
}

func lookupRunUser(name string) (int, int, error) {
	line, err := runGetent("passwd", name)
	if err != nil {
		return 0, 0, fmt.Errorf("resolve run user %s: %w", name, err)
	}
	parts := strings.Split(line, ":")
	if len(parts) != 7 {
		return 0, 0, fmt.Errorf("malformed passwd entry for %s: %q", name, line)
	}
	uid, err := strconv.Atoi(parts[2])
	if err != nil {
		return 0, 0, fmt.Errorf("parse uid for %s: %w", name, err)
	}
	gid, err := strconv.Atoi(parts[3])
	if err != nil {
		return 0, 0, fmt.Errorf("parse gid for %s: %w", name, err)
	}
	return uid, gid, nil
}

func runGetent(database, key string) (string, error) {
	if _, err := exec.LookPath("getent"); err != nil {
		return "", fmt.Errorf("getent not found in PATH")
	}
	out, err := exec.Command("getent", database, key).CombinedOutput() //nolint:gosec // Fixed getent binary with validated lookup arguments.
	if err != nil {
		return "", fmt.Errorf("getent %s %s: %w: %s", database, key, err, strings.TrimSpace(string(out)))
	}
	line := strings.TrimSpace(string(out))
	if line == "" {
		return "", fmt.Errorf("no entry returned")
	}
	return strings.Split(line, "\n")[0], nil
}

func stageTLSArtifacts(opts Options, uid, gid int) (bool, error) {
	configChanged, err := stageConfigArtifact(opts, uid, gid)
	if err != nil {
		return false, err
	}

	localTLSChanged, err := stageLocalTLSArtifacts(opts, uid, gid)
	if err != nil {
		return false, err
	}

	return configChanged || localTLSChanged, nil
}

func stageOnlyLocalTLSArtifacts(opts Options, uid, gid int) (bool, error) {
	return stageLocalTLSArtifacts(opts, uid, gid)
}

func stageLocalTLSArtifacts(opts Options, _, gid int) (bool, error) {
	if err := validateTLSBundleOrder(opts.TLSCertSource); err != nil {
		return false, fmt.Errorf("validate tls cert bundle order: %w", err)
	}

	certChanged, err := copyFileAtomicOwned(opts.TLSCertSource, opts.TLSCertDest, 0o640, 0, gid)
	if err != nil {
		return false, fmt.Errorf("stage tls cert: %w", err)
	}

	keyChanged, err := copyFileAtomicOwned(opts.TLSKeySource, opts.TLSKeyDest, 0o640, 0, gid)
	if err != nil {
		return false, fmt.Errorf("stage tls key: %w", err)
	}

	return certChanged || keyChanged, nil
}

func stageConfigArtifact(opts Options, uid, gid int) (bool, error) {
	cfg, err := Load(opts.ConfigSource)
	if err != nil {
		return false, fmt.Errorf("load config source %s: %w", opts.ConfigSource, err)
	}

	stagedCAs := make(map[string]*stagedTrustedCA)

	runtimeCfg, err := buildRuntimeConfig(cfg, uid, gid, stagedCAs)
	if err != nil {
		return false, fmt.Errorf("build runtime config: %w", err)
	}
	if err = app.ValidateRuntimeConfig(runtimeCfg); err != nil {
		return false, fmt.Errorf("validate generated runtime config against json schema: %w", err)
	}

	jsonConfig, err := json.MarshalIndent(runtimeCfg, "", "  ")
	if err != nil {
		return false, fmt.Errorf("marshal config json for %s: %w", opts.ConfigDest, err)
	}
	jsonConfig = append(jsonConfig, '\n')

	configChanged, err := writeFileAtomicOwned(opts.ConfigDest, jsonConfig, 0o640, 0, gid)
	if err != nil {
		return false, fmt.Errorf("stage runtime config %s: %w", opts.ConfigDest, err)
	}

	trustedCAChanged := false
	for _, entry := range stagedCAs {
		if entry.changed {
			trustedCAChanged = true
			break
		}
	}

	return configChanged || trustedCAChanged, nil
}

func buildRuntimeConfig(cfg *Config, uid, gid int, stagedCAs map[string]*stagedTrustedCA) (*server.Config, error) {
	resolved := &server.Config{Routes: make([]server.Route, 0, len(cfg.Routes))}
	if stagedCAs == nil {
		stagedCAs = make(map[string]*stagedTrustedCA)
	}
	for _, route := range cfg.Routes {
		allowedIPv4Ranges, err := translateAllowedIPv4(route.AllowedIPv4)
		if err != nil {
			return nil, fmt.Errorf("route path=%q allowed_ipv4: %w", route.Path, err)
		}

		var rewriteBaseHref *bool
		if route.RewriteBaseHref != nil {
			v := *route.RewriteBaseHref
			rewriteBaseHref = &v
		}

		var rewriteLocation *server.RewriteLocation
		if route.RewriteLocation != nil {
			rewriteLocation = &server.RewriteLocation{
				Match:   route.RewriteLocation.Match,
				Replace: route.RewriteLocation.Replace,
			}
		}

		hasRedirect := strings.TrimSpace(route.Redirect) != ""
		if hasRedirect {
			resolved.Routes = append(resolved.Routes, server.Route{
				Path:              route.Path,
				AllowedIPv4Ranges: allowedIPv4Ranges,
				Redirect:          strings.TrimSpace(route.Redirect),
			})
		}

		if strings.TrimSpace(route.Handler) == "" {
			if !hasRedirect {
				return nil, fmt.Errorf("route path=%q has neither handler nor redirect", route.Path)
			}
			continue
		}

		handler, err := buildRuntimeHandler(route, uid, gid, stagedCAs)
		if err != nil {
			return nil, fmt.Errorf("route path=%q handler=%q: %w", route.Path, route.Handler, err)
		}

		var wsURL string
		if !route.Websocket.IsDisabled() {
			if override := route.Websocket.URL(); override != "" {
				wsURL = override
			} else if derived, ok := autoWebsocketURL(route.Handler); ok {
				wsURL = derived
			}
		}

		var wsHandler *server.Handler
		if wsURL != "" {
			wsh, wsErr := buildRuntimeHandlerForURL(wsURL, route.Insecure, route.AbortiveClose, route.TrustedCA, uid, gid, stagedCAs)
			if wsErr != nil {
				return nil, fmt.Errorf("route path=%q websocket=%q: %w", route.Path, wsURL, wsErr)
			}
			wsHandler = &wsh
		}

		resolved.Routes = append(resolved.Routes, server.Route{
			Path:              route.Path,
			AllowedIPv4Ranges: allowedIPv4Ranges,
			Browse:            route.Browse,
			Handler:           &handler,
			WebsocketHandler:  wsHandler,
			RewriteLocation:   rewriteLocation,
			RewriteBaseHref:   rewriteBaseHref,
			RewriteHost:       strings.TrimSpace(route.RewriteHost),
		})
	}
	return resolved, nil
}

type stagedTrustedCA struct {
	sourcePath string
	destPath   string
	indexBySum map[[32]byte]int
	pemBlocks  [][]byte
	changed    bool
}

func buildRuntimeHandler(route Route, uid, gid int, stagedCAs map[string]*stagedTrustedCA) (server.Handler, error) {
	return buildRuntimeHandlerForURL(route.Handler, route.Insecure, route.AbortiveClose, route.TrustedCA, uid, gid, stagedCAs)
}

func buildRuntimeHandlerForURL(handlerURL string, insecure bool, abortiveClose bool, trustedCA *TrustedCA, uid, gid int, stagedCAs map[string]*stagedTrustedCA) (server.Handler, error) {
	u, err := url.Parse(handlerURL)
	if err != nil || u.Scheme == "" {
		return server.Handler{}, fmt.Errorf("invalid handler URL")
	}

	protocol := strings.ToLower(u.Scheme)
	if protocol == "file" {
		host := strings.TrimSpace(u.Host)
		if host != "" && host != "localhost" {
			return server.Handler{}, fmt.Errorf("file handler host must be empty or localhost")
		}
		if strings.TrimSpace(u.Path) == "" || !filepath.IsAbs(u.Path) {
			return server.Handler{}, fmt.Errorf("file handler path must be absolute")
		}
		if trustedCA != nil {
			return server.Handler{}, fmt.Errorf("trusted_ca is not supported for file handlers")
		}
		if abortiveClose {
			return server.Handler{}, fmt.Errorf("abortive_close is not supported for file handlers")
		}
		return server.Handler{
			Protocol: "file",
			Path:     u.Path,
		}, nil
	}
	if u.Host == "" {
		return server.Handler{}, fmt.Errorf("invalid handler URL")
	}

	hostname := u.Hostname()
	port := u.Port()
	if port == "" {
		switch protocol {
		case "http", "ws":
			port = "80"
		case "https", "wss":
			port = "443"
		default:
			return server.Handler{}, fmt.Errorf("unsupported scheme %q", u.Scheme)
		}
	}

	portNum, err := strconv.Atoi(port)
	if err != nil {
		return server.Handler{}, fmt.Errorf("invalid port %q: %w", port, err)
	}

	resolvedIPs, err := lookupIPv4Addresses(hostname)
	if err != nil {
		return server.Handler{}, err
	}

	var resolvedTrustedCA *server.TrustedCA
	handlerCfg := server.Handler{
		Protocol:      protocol,
		Hostname:      hostname,
		Port:          portNum,
		Path:          u.Path,
		RawQuery:      u.RawQuery,
		IPv4Addresses: resolvedIPs,
		AbortiveClose: abortiveClose,
	}
	switch {
	case trustedCA != nil:
		// Explicit trusted_ca: always hard-fail. Silently falling back to
		// system trust would defeat the operator's explicit trust anchor.
		resolvedTrustedCA, err = stageTrustedCA(trustedCA, handlerCfg, uid, gid, stagedCAs)
		if err != nil {
			return server.Handler{}, err
		}
	case insecure:
		// insecure (cert-pin) mode: hard-fail for non-loopback backends.
		// For loopback backends the service may not be running yet at daemon
		// start time; a staging failure is treated as non-fatal and falls
		// back to system trust for this reload cycle.
		resolvedTrustedCA, err = stageInsecureTrustedCert(handlerCfg, uid, gid, stagedCAs)
		if err != nil {
			if !isLoopbackHandler(handlerCfg) {
				return server.Handler{}, err
			}
			resolvedTrustedCA = nil
		}
	case protocol == "https" || protocol == "wss":
		// Auto-discovery mode: the operator did not configure an explicit CA.
		// For non-loopback backends degrade gracefully only on transient fetch
		// failures (backend unreachable). For loopback backends degrade on any
		// TLS error — the local service may not be running yet.
		resolvedTrustedCA, err = stageAutoTrustedCA(handlerCfg, uid, gid, stagedCAs)
		if err != nil {
			if !isTLSBackendCertFetchError(err) && !isLoopbackHandler(handlerCfg) {
				return server.Handler{}, err
			}
			resolvedTrustedCA = nil
		}
	}

	handlerCfg.TrustedCA = resolvedTrustedCA
	return handlerCfg, nil
}

func isTLSBackendCertFetchError(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "fetch handler TLS certificates for")
}

// isLoopbackHandler returns true when every resolved IPv4 address for the
// handler is a loopback address (127.x.x.x). Loopback backends are subject
// to more lenient TLS staging: the local service may not be running yet at
// daemon start time.
func isLoopbackHandler(handler server.Handler) bool {
	if len(handler.IPv4Addresses) == 0 {
		return false
	}
	for _, rawIP := range handler.IPv4Addresses {
		ip := net.ParseIP(rawIP)
		if ip == nil || !ip.IsLoopback() {
			return false
		}
	}
	return true
}

func autoWebsocketURL(handlerRawURL string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(handlerRawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	default:
		return "", false
	}
	return u.String(), true
}

func lookupIPv4Addresses(hostname string) ([]string, error) {
	if ip := net.ParseIP(hostname); ip != nil {
		v4 := ip.To4()
		if v4 == nil {
			return nil, fmt.Errorf("handler host %q is not IPv4", hostname)
		}
		return []string{v4.String()}, nil
	}

	ips, err := net.LookupIP(hostname)
	if err != nil {
		return nil, fmt.Errorf("dns lookup failed: %w", err)
	}
	v4s := make([]string, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		s := v4.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		v4s = append(v4s, s)
	}
	if len(v4s) == 0 {
		return nil, fmt.Errorf("dns lookup returned no IPv4 addresses")
	}
	sort.Strings(v4s)
	return v4s, nil
}

func stageTrustedCA(trustedCA *TrustedCA, handler server.Handler, uid, gid int, stagedCAs map[string]*stagedTrustedCA) (*server.TrustedCA, error) {
	if trustedCA == nil {
		return nil, nil
	}

	sourcePath := strings.TrimSpace(trustedCA.CertPath)
	name := strings.TrimSpace(trustedCA.Name)
	if sourcePath == "" || name == "" {
		return nil, fmt.Errorf("trusted_ca requires both name and cert_path")
	}

	entry, ok := stagedCAs[name]
	if ok && entry.sourcePath != sourcePath {
		return nil, fmt.Errorf("trusted_ca name %q is used with multiple cert_path values", name)
	}

	if err := ensureRuntimeTrustedCADir(uid, gid); err != nil {
		return nil, err
	}

	caCerts, err := fetchVerifiedHandlerCACerts(handler, sourcePath)
	if err != nil {
		return nil, err
	}

	if !ok {
		entry = &stagedTrustedCA{
			sourcePath: sourcePath,
			destPath:   filepath.Join(DefaultRuntimeTrustedCADir, "ca-"+name+".crt"),
			indexBySum: make(map[[32]byte]int),
			pemBlocks:  make([][]byte, 0, len(caCerts)),
		}
		stagedCAs[name] = entry
	}

	for _, cert := range caCerts {
		sum := sha256.Sum256(cert.Raw)
		if _, exists := entry.indexBySum[sum]; exists {
			continue
		}
		entry.indexBySum[sum] = len(entry.pemBlocks)
		entry.pemBlocks = append(entry.pemBlocks, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	}

	changed, err := writeTrustedCAFile(entry.destPath, entry.pemBlocks, uid, gid)
	if err != nil {
		return nil, fmt.Errorf("stage trusted_ca %q: %w", name, err)
	}
	entry.changed = entry.changed || changed

	return &server.TrustedCA{Name: name, File: filepath.Base(entry.destPath)}, nil
}

func stageAutoTrustedCA(handler server.Handler, uid, gid int, stagedCAs map[string]*stagedTrustedCA) (*server.TrustedCA, error) {
	name := autoTrustedCAName(handler)
	key := "auto:" + name

	entry, ok := stagedCAs[name]
	if ok && entry.sourcePath != key {
		return nil, fmt.Errorf("auto trusted_ca name %q collides with another trusted_ca entry", name)
	}

	if err := ensureRuntimeTrustedCADir(uid, gid); err != nil {
		return nil, err
	}

	caCerts, err := fetchVerifiedHandlerOSCACerts(handler)
	if err != nil {
		return nil, err
	}

	if !ok {
		entry = &stagedTrustedCA{
			sourcePath: key,
			destPath:   filepath.Join(DefaultRuntimeTrustedCADir, "ca-"+name+".crt"),
			indexBySum: make(map[[32]byte]int),
			pemBlocks:  make([][]byte, 0, len(caCerts)),
		}
		stagedCAs[name] = entry
	}

	for _, cert := range caCerts {
		sum := sha256.Sum256(cert.Raw)
		if _, exists := entry.indexBySum[sum]; exists {
			continue
		}
		entry.indexBySum[sum] = len(entry.pemBlocks)
		entry.pemBlocks = append(entry.pemBlocks, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	}

	changed, err := writeTrustedCAFile(entry.destPath, entry.pemBlocks, uid, gid)
	if err != nil {
		return nil, fmt.Errorf("stage auto trusted_ca %q: %w", name, err)
	}
	entry.changed = entry.changed || changed

	return &server.TrustedCA{Name: name, File: filepath.Base(entry.destPath)}, nil
}

func stageInsecureTrustedCert(handler server.Handler, uid, gid int, stagedCAs map[string]*stagedTrustedCA) (*server.TrustedCA, error) {
	name := insecureTrustedCertName(handler)
	key := "insecure:" + name

	entry, ok := stagedCAs[name]
	if ok && entry.sourcePath != key {
		return nil, fmt.Errorf("insecure trusted_ca name %q collides with another trusted_ca entry", name)
	}

	if err := ensureRuntimeTrustedCADir(uid, gid); err != nil {
		return nil, err
	}

	peerCerts, err := fetchHandlerPeerCertificates(handler)
	if err != nil {
		return nil, err
	}
	if len(peerCerts) == 0 {
		return nil, fmt.Errorf("handler %s presented no TLS certificates", formatRuntimeHandler(handler))
	}

	leafCert := peerCerts[0]
	pemBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafCert.Raw})

	if !ok {
		entry = &stagedTrustedCA{
			sourcePath: key,
			destPath:   filepath.Join(DefaultRuntimeTrustedCADir, "ca-"+name+".crt"),
			indexBySum: make(map[[32]byte]int),
			pemBlocks:  make([][]byte, 0, 1),
		}
		stagedCAs[name] = entry
	}

	sum := sha256.Sum256(leafCert.Raw)
	if _, exists := entry.indexBySum[sum]; !exists {
		entry.indexBySum[sum] = len(entry.pemBlocks)
		entry.pemBlocks = append(entry.pemBlocks, pemBlock)
	}

	changed, err := writeTrustedCAFile(entry.destPath, entry.pemBlocks, uid, gid)
	if err != nil {
		return nil, fmt.Errorf("stage insecure trusted_ca %q: %w", name, err)
	}
	entry.changed = entry.changed || changed

	return &server.TrustedCA{Name: name, File: filepath.Base(entry.destPath), PinCert: true}, nil
}

func insecureTrustedCertName(handler server.Handler) string {
	sum := sha256.Sum256([]byte("insecure:" + formatRuntimeHandler(handler)))
	return fmt.Sprintf("insecure-%x", sum[:6])
}

func autoTrustedCAName(handler server.Handler) string {
	sum := sha256.Sum256([]byte(formatRuntimeHandler(handler)))
	return fmt.Sprintf("auto-%x", sum[:6])
}

func ensureRuntimeTrustedCADir(_, gid int) error {
	if err := ensureOwnedDir(DefaultRuntimeTrustedCADir, 0, gid); err != nil {
		return fmt.Errorf("prepare trusted_ca runtime directory %s: %w", DefaultRuntimeTrustedCADir, err)
	}
	return nil
}

func fetchVerifiedHandlerCACerts(handler server.Handler, sourcePath string) ([]*x509.Certificate, error) {
	localPEM, err := os.ReadFile(sourcePath)
	if err != nil {
		return nil, fmt.Errorf("read trusted_ca %s: %w", sourcePath, err)
	}
	localCerts, err := parseCertificatesFromPEM(localPEM)
	if err != nil {
		return nil, fmt.Errorf("parse trusted_ca %s: %w", sourcePath, err)
	}

	peerCerts, err := fetchHandlerPeerCertificates(handler)
	if err != nil {
		return nil, err
	}
	if len(peerCerts) == 0 {
		return nil, fmt.Errorf("handler %s presented no TLS certificates", formatRuntimeHandler(handler))
	}

	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	for _, cert := range localCerts {
		roots.AddCert(cert)
		if !isSelfSignedCertificate(cert) {
			intermediates.AddCert(cert)
		}
	}
	for _, cert := range peerCerts[1:] {
		intermediates.AddCert(cert)
	}

	verifiedChains, err := peerCerts[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
	})
	if err != nil {
		return nil, fmt.Errorf("verify handler %s against trusted_ca %s: %w", formatRuntimeHandler(handler), sourcePath, err)
	}
	if handler.Hostname != "" {
		if err := app.VerifyCertificateHostname(peerCerts[0], handler.Hostname); err != nil {
			return nil, fmt.Errorf("verify handler %s hostname against trusted_ca %s: %w", formatRuntimeHandler(handler), sourcePath, err)
		}
	}

	chain := longestVerifiedChain(verifiedChains)
	if len(chain) == 0 {
		return nil, fmt.Errorf("no verified certificate chain found for handler %s", formatRuntimeHandler(handler))
	}
	chain = appendLocalParentChain(chain, localCerts)

	caCerts := make([]*x509.Certificate, 0, len(chain)-1)
	for _, cert := range chain[1:] {
		if cert.IsCA {
			caCerts = append(caCerts, cert)
		}
	}
	if len(caCerts) == 0 {
		return nil, fmt.Errorf("no validating CA certificates found for handler %s", formatRuntimeHandler(handler))
	}
	return caCerts, nil
}

func fetchVerifiedHandlerOSCACerts(handler server.Handler) ([]*x509.Certificate, error) {
	peerCerts, err := fetchHandlerPeerCertificates(handler)
	if err != nil {
		return nil, err
	}
	if len(peerCerts) == 0 {
		return nil, fmt.Errorf("handler %s presented no TLS certificates", formatRuntimeHandler(handler))
	}

	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load system cert pool: %w", err)
	}
	if roots == nil {
		return nil, fmt.Errorf("load system cert pool: empty pool")
	}

	intermediates := x509.NewCertPool()
	for _, cert := range peerCerts[1:] {
		intermediates.AddCert(cert)
	}

	verifiedChains, err := peerCerts[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
	})
	if err != nil {
		return nil, fmt.Errorf("verify handler %s against system trust store: %w", formatRuntimeHandler(handler), err)
	}
	if handler.Hostname != "" {
		if err := app.VerifyCertificateHostname(peerCerts[0], handler.Hostname); err != nil {
			return nil, fmt.Errorf("verify handler %s hostname against system trust store: %w", formatRuntimeHandler(handler), err)
		}
	}

	chain := longestVerifiedChain(verifiedChains)
	if len(chain) == 0 {
		return nil, fmt.Errorf("no verified certificate chain found for handler %s", formatRuntimeHandler(handler))
	}

	caCerts := make([]*x509.Certificate, 0, len(chain)-1)
	for _, cert := range chain[1:] {
		if cert.IsCA {
			caCerts = append(caCerts, cert)
		}
	}
	if len(caCerts) == 0 {
		return nil, fmt.Errorf("no validating CA certificates found for handler %s", formatRuntimeHandler(handler))
	}
	return caCerts, nil
}

func fetchHandlerPeerCertificates(handler server.Handler) ([]*x509.Certificate, error) {
	dialer := &net.Dialer{Timeout: tlsBackendProbeTimeout}
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // Intentionally fetches peer chain before explicit verification or pinning.
		ServerName:         handler.Hostname,
		MinVersion:         tls.VersionTLS12,
	}

	var errs []string
	for _, rawIP := range handler.IPv4Addresses {
		addr := net.JoinHostPort(rawIP, strconv.Itoa(handler.Port))
		conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsConfig)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", rawIP, err))
			continue
		}
		state := conn.ConnectionState()
		_ = conn.Close()
		return state.PeerCertificates, nil
	}
	return nil, fmt.Errorf("fetch handler TLS certificates for %s failed: %s", formatRuntimeHandler(handler), strings.Join(errs, "; "))
}

func formatRuntimeHandler(handler server.Handler) string {
	return (&url.URL{
		Scheme:   handler.Protocol,
		Host:     net.JoinHostPort(handler.Hostname, strconv.Itoa(handler.Port)),
		Path:     handler.Path,
		RawQuery: handler.RawQuery,
	}).String()
}

func longestVerifiedChain(chains [][]*x509.Certificate) []*x509.Certificate {
	var best []*x509.Certificate
	for _, chain := range chains {
		if len(chain) > len(best) {
			best = chain
		}
	}
	return best
}

func appendLocalParentChain(chain []*x509.Certificate, localCerts []*x509.Certificate) []*x509.Certificate {
	seen := make(map[[32]byte]struct{}, len(chain))
	for _, cert := range chain {
		seen[sha256.Sum256(cert.Raw)] = struct{}{}
	}

	current := chain[len(chain)-1]
	for {
		if isSelfSignedCertificate(current) {
			return chain
		}
		parent := findParentCertificate(current, localCerts, seen)
		if parent == nil {
			return chain
		}
		chain = append(chain, parent)
		sum := sha256.Sum256(parent.Raw)
		seen[sum] = struct{}{}
		current = parent
	}
}

func findParentCertificate(child *x509.Certificate, candidates []*x509.Certificate, seen map[[32]byte]struct{}) *x509.Certificate {
	for _, candidate := range candidates {
		sum := sha256.Sum256(candidate.Raw)
		if _, exists := seen[sum]; exists {
			continue
		}
		if !bytes.Equal(child.RawIssuer, candidate.RawSubject) {
			continue
		}
		if err := child.CheckSignatureFrom(candidate); err != nil {
			continue
		}
		return candidate
	}
	return nil
}

func isSelfSignedCertificate(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return false
	}
	return cert.CheckSignatureFrom(cert) == nil
}

func writeTrustedCAFile(destPath string, pemBlocks [][]byte, _, gid int) (bool, error) {
	content := make([]byte, 0)
	for _, block := range pemBlocks {
		content = append(content, block...)
	}
	return writeFileAtomicOwned(destPath, content, 0o640, 0, gid)
}

func validateTLSBundleOrder(certPath string) error {
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", certPath, err)
	}

	certs, err := parseCertificatesFromPEM(pemBytes)
	if err != nil {
		return err
	}
	if len(certs) < 2 {
		if len(certs) == 1 && isSelfSignedCertificate(certs[0]) {
			return nil
		}
		return fmt.Errorf("bundle must contain leaf certificate first, followed by issuing intermediate/sub-CA certificate (or a single self-signed certificate)")
	}

	leaf := certs[0]
	parent := certs[1]
	if !bytes.Equal(leaf.RawIssuer, parent.RawSubject) {
		return fmt.Errorf("first certificate is not issued by the second certificate (expected leaf first, then intermediate/sub-CA)")
	}
	if err := leaf.CheckSignatureFrom(parent); err != nil {
		return fmt.Errorf("leaf certificate signature does not verify against second certificate: %w", err)
	}

	return nil
}

func copyFileAtomicOwned(src, dst string, mode os.FileMode, uid, gid int) (bool, error) {
	content, err := os.ReadFile(src) //nolint:gosec // Operator-configured source TLS certificate/key path.
	if err != nil {
		return false, fmt.Errorf("read %s: %w", src, err)
	}

	return writeFileAtomicOwned(dst, content, mode, uid, gid)
}

func writeFileAtomic(dst string, content []byte, mode os.FileMode) (bool, error) {
	return writeFileAtomicOwned(dst, content, mode, -1, -1)
}

func writeFileAtomicOwned(dst string, content []byte, mode os.FileMode, uid, gid int) (bool, error) {
	same, err := existingRegularFileMatches(dst, content, mode, uid, gid)
	if err != nil {
		return false, err
	}
	if same {
		return false, nil
	}

	dir := filepath.Dir(dst)
	base := filepath.Base(dst)
	tmp, err := os.CreateTemp(dir, base+".tmp-")
	if err != nil {
		return false, fmt.Errorf("create temp file for %s: %w", dst, err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	if uid >= 0 || gid >= 0 {
		if err = tmp.Chown(uid, gid); err != nil {
			_ = tmp.Close()
			return false, fmt.Errorf("chown temp file for %s: %w", dst, err)
		}
	}
	if err = tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("chmod temp file for %s: %w", dst, err)
	}
	if _, err = tmp.Write(content); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("write temp file for %s: %w", dst, err)
	}
	if err = tmp.Close(); err != nil {
		return false, fmt.Errorf("close temp file for %s: %w", dst, err)
	}
	if err = os.Rename(tmpPath, dst); err != nil {
		return false, fmt.Errorf("publish %s: %w", dst, err)
	}
	return true, nil
}

func existingRegularFileMatches(dst string, content []byte, mode os.FileMode, uid, gid int) (bool, error) {
	f, err := os.OpenFile(dst, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // Refuse symlinks when inspecting destination.
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("open destination %s: %w", dst, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return false, fmt.Errorf("stat destination %s: %w", dst, err)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("destination %s is not a regular file", dst)
	}
	if info.Mode().Perm() != mode.Perm() || !fileOwnerMatches(info, uid, gid) {
		return false, nil
	}
	existing, err := io.ReadAll(f)
	if err != nil {
		return false, fmt.Errorf("read destination %s: %w", dst, err)
	}
	return bytes.Equal(existing, content), nil
}

func fileOwnerMatches(info os.FileInfo, uid, gid int) bool {
	if uid < 0 && gid < 0 {
		return true
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if uid >= 0 && int(st.Uid) != uid {
		return false
	}
	if gid >= 0 && int(st.Gid) != gid {
		return false
	}
	return true
}

func filterPIDsBoundToPorts(
	procRoot, httpAddr, httpsAddr string,
	pids []int,
	lookupInodes func(int) (map[string]struct{}, error),
) ([]int, error) {
	ports := []struct {
		label string
		addr  string
	}{
		{label: "http", addr: httpAddr},
		{label: "https", addr: httpsAddr},
	}

	candidates := pids
	for _, p := range ports {
		port, err := parsePort(p.addr)
		if err != nil {
			return nil, fmt.Errorf("%s port parse failed for %s: %w", p.label, p.addr, err)
		}
		inodes, err := lookupInodes(port)
		if err != nil {
			return nil, fmt.Errorf("%s port lookup failed for %s: %w", p.label, p.addr, err)
		}
		if len(inodes) == 0 {
			return nil, fmt.Errorf("%s port %s is not currently bound", p.label, p.addr)
		}
		owners := pidsOwningInodes(procRoot, candidates, inodes)
		if len(owners) == 0 {
			return nil, fmt.Errorf("%s port %s is not bound by a running webd process", p.label, p.addr)
		}
		candidates = owners
	}

	slices.Sort(candidates)
	return candidates, nil
}

func parsePort(addr string) (int, error) {
	_, portStr, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		portStr = strings.TrimPrefix(addr, ":")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return 0, fmt.Errorf("parse port %q: %w", portStr, err)
	}
	return port, nil
}

func pidsOwningInodes(procRoot string, pids []int, inodes map[string]struct{}) []int {
	owners := make([]int, 0, len(pids))
	for _, pid := range pids {
		fdDir := filepath.Join(procRoot, strconv.Itoa(pid), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if _, ok := inodes[inode]; ok {
				owners = append(owners, pid)
				break
			}
		}
	}
	return owners
}

func findHTTPSDPIDs(procRoot string, runUID int, expectedExe string) ([]int, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", procRoot, err)
	}

	var expectedResolved string
	if expectedExe != "" {
		if resolved, resolveErr := filepath.EvalSymlinks(expectedExe); resolveErr == nil {
			expectedResolved = resolved
		}
	}

	self := os.Getpid()
	pids := make([]int, 0)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, convErr := strconv.Atoi(entry.Name())
		if convErr != nil || pid == self {
			continue
		}
		pidDir := filepath.Join(procRoot, entry.Name())
		if isVerifiedWebdProcess(pidDir, runUID, expectedExe, expectedResolved) {
			pids = append(pids, pid)
		}
	}
	slices.Sort(pids)
	return pids, nil
}

func isVerifiedWebdProcess(pidDir string, runUID int, expectedExe, expectedResolved string) bool {
	comm, err := os.ReadFile(filepath.Join(pidDir, "comm")) //nolint:gosec // Reads /proc/<pid>/comm for numeric PID entries.
	if err != nil || strings.TrimSpace(string(comm)) != "webd" {
		return false
	}

	statusBytes, err := os.ReadFile(filepath.Join(pidDir, "status")) //nolint:gosec // Reads /proc/<pid>/status for numeric PID entries.
	if err != nil {
		return false
	}
	realUID, effectiveUID, ok := parseProcStatusUIDs(string(statusBytes))
	if !ok || realUID != runUID || effectiveUID != runUID {
		return false
	}

	exeTarget, err := os.Readlink(filepath.Join(pidDir, "exe"))
	return err == nil && matchesExpectedWebdExe(exeTarget, expectedExe, expectedResolved)
}

func parseProcStatusUIDs(status string) (int, int, bool) {
	for line := range strings.SplitSeq(status, "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) < 2 {
			return 0, 0, false
		}
		r, err1 := strconv.Atoi(fields[0])
		e, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil {
			return 0, 0, false
		}
		return r, e, true
	}
	return 0, 0, false
}

func matchesExpectedWebdExe(exeTarget, expectedExe, expectedResolved string) bool {
	cleanExe := strings.TrimSuffix(strings.TrimSpace(exeTarget), " (deleted)")
	if cleanExe == "" {
		return false
	}
	if expectedResolved != "" {
		return cleanExe == expectedResolved || cleanExe == expectedExe
	}
	if expectedExe != "" {
		return cleanExe == expectedExe || filepath.Base(cleanExe) == "webd"
	}
	return filepath.Base(cleanExe) == "webd"
}
