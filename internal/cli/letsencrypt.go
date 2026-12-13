package cli

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/mail"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"webd/internal/app"
)

// LetsEncryptOptions controls ACME certificate issuance and deployment.
type LetsEncryptOptions struct {
	Host         string
	Email        string
	DirectoryURL string
	ChallengeDir string
	CertPath     string
	KeyPath      string
	Deploy       bool
	NoPostfixACL bool

	Reload Options
}

func defaultLetsEncryptOptions() LetsEncryptOptions {
	reload := DefaultOptions()
	return LetsEncryptOptions{
		Host:         "",
		Email:        "",
		DirectoryURL: acme.LetsEncryptURL,
		ChallengeDir: filepath.Join(DefaultRuntimeTLSDir, "acme-challenge"),
		CertPath:     "",
		KeyPath:      "",
		Deploy:       true,
		Reload:       reload,
	}
}

// RunLetsEncrypt requests a Let's Encrypt certificate using HTTP-01 challenge,
// stores cert+chain and key on disk, and optionally deploys them to a running webd.
func RunLetsEncrypt(opts LetsEncryptOptions) error {
	return runLetsEncrypt(os.Stderr, opts)
}

func runLetsEncrypt(logOut io.Writer, opts LetsEncryptOptions) error {
	if err := validateLetsEncryptOptions(opts); err != nil {
		return err
	}
	logs, err := app.NewForCommandWithOutput("webctl", false, logOut)
	if err != nil {
		return fmt.Errorf("setup syslog loggers: %w", err)
	}
	defer func() {
		_ = logs.Close()
	}()
	if os.Geteuid() != 0 {
		return fmt.Errorf("letsencrypt requires root to write cert/key paths and challenge files")
	}

	host, err := resolveACMEHost(opts.Host, localFQDN)
	if err != nil {
		return err
	}
	output, err := planACMEOutput(opts, host, time.Now().UTC())
	if err != nil {
		return err
	}
	challenge, err := prepareACMEFiles(opts, output)
	if err != nil {
		return err
	}

	return withACMEService(runSystemctl, waitForACMEHTTP, func() error {
		return issueLetsEncrypt(opts, output, challenge, logs)
	})
}

func resolveACMEHost(configured string, resolveLocal func() (string, error)) (string, error) {
	host := strings.TrimSpace(configured)
	if host == "" {
		resolved, err := resolveLocal()
		if err != nil {
			return "", fmt.Errorf("resolve local fqdn: %w", err)
		}
		host = resolved
	}
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if err := validateACMEHost(host); err != nil {
		return "", err
	}
	return host, nil
}

type acmeOutput struct {
	host, cert, key string
	defaultLayout   bool
	now             time.Time
}

func planACMEOutput(opts LetsEncryptOptions, host string, now time.Time) (acmeOutput, error) {
	certPath, keyPath, useDefaultLayout, err := resolveLetsEncryptOutputPaths(host, opts.CertPath, opts.KeyPath, now)
	if err != nil {
		return acmeOutput{}, err
	}
	return acmeOutput{host: host, cert: certPath, key: keyPath, defaultLayout: useDefaultLayout, now: now}, nil
}

type acmeChallengeDir struct {
	path     string
	uid, gid int
}

func prepareACMEFiles(opts LetsEncryptOptions, output acmeOutput) (acmeChallengeDir, error) {
	runUID, runGID, err := lookupRunUser(opts.Reload.RunUser)
	if err != nil {
		return acmeChallengeDir{}, err
	}
	//nolint:gosec // Preserve traversability of certificate directories for consumers.
	if err := os.MkdirAll(filepath.Dir(output.cert), 0o755); err != nil {
		return acmeChallengeDir{}, fmt.Errorf("create cert output dir for %s: %w", output.cert, err)
	}
	if err := os.MkdirAll(filepath.Dir(output.key), 0o700); err != nil {
		return acmeChallengeDir{}, fmt.Errorf("create key output dir for %s: %w", output.key, err)
	}
	if err := ensureChallengeDir(opts.ChallengeDir, runUID, runGID); err != nil {
		return acmeChallengeDir{}, err
	}
	return acmeChallengeDir{path: opts.ChallengeDir, uid: runUID, gid: runGID}, nil
}

func issueLetsEncrypt(opts LetsEncryptOptions, output acmeOutput, challenge acmeChallengeDir, logs *app.LoggerSet) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	client, err := registerACMEAccount(ctx, opts, output.host)
	if err != nil {
		return err
	}
	pair, err := requestACMEPair(ctx, client, output.host, challenge)
	if err != nil {
		return err
	}
	return publishACMEPair(opts, output, logs, pair, acmePublishEffects{
		installPair: func(files []managedFile) error {
			return installManagedFiles(files, nil, nil)
		},
		installLinks: ensureLetsEncryptDefaultSymlinks,
		grantAccess:  grantACMEPostfixAccess,
		reloadMail:   checkAndReloadPostfix,
		deploy:       Run,
	})
}

func registerACMEAccount(ctx context.Context, opts LetsEncryptOptions, host string) (*acme.Client, error) {
	acctKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate acme account key: %w", err)
	}
	acmeClient := &acme.Client{
		Key:          acctKey,
		DirectoryURL: strings.TrimSpace(opts.DirectoryURL),
		UserAgent:    "webctl/" + app.VersionString(),
	}

	account := &acme.Account{}
	email := strings.TrimSpace(opts.Email)
	if email == "" {
		email = defaultACMEEmailForHost(host)
	}
	if email != "" {
		account.Contact = []string{"mailto:" + email}
	}
	if _, err := acmeClient.Register(ctx, account, acme.AcceptTOS); err != nil {
		return nil, fmt.Errorf("register acme account: %w", err)
	}
	return acmeClient, nil
}

type acmePair struct {
	cert, key []byte
}

func requestACMEPair(ctx context.Context, client *acme.Client, host string, dir acmeChallengeDir) (_ acmePair, result error) {
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(host))
	if err != nil {
		return acmePair{}, fmt.Errorf("create acme order for %q: %w", host, err)
	}

	challengeFiles := make([]string, 0, len(order.AuthzURLs))
	defer func() {
		for _, p := range challengeFiles {
			if removeErr := os.Remove(p); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				result = errors.Join(result, fmt.Errorf("remove acme challenge %s: %w", p, removeErr))
			}
		}
	}()

	for _, authzURL := range order.AuthzURLs {
		tokenPath, authErr := stageACMEAuthorization(ctx, client, authzURL, dir)
		if tokenPath != "" {
			challengeFiles = append(challengeFiles, tokenPath)
		}
		if authErr != nil {
			return acmePair{}, authErr
		}
	}
	cert, key, err := finalizeACMEPair(ctx, client, order.URI, host)
	return acmePair{cert: cert, key: key}, err
}

func stageACMEAuthorization(ctx context.Context, client *acme.Client, authzURL string, dir acmeChallengeDir) (string, error) {
	authz, err := client.GetAuthorization(ctx, authzURL)
	if err != nil {
		return "", fmt.Errorf("get authorization %s: %w", authzURL, err)
	}
	if authz.Status == acme.StatusValid {
		return "", nil
	}

	var challenge *acme.Challenge
	for _, c := range authz.Challenges {
		if c != nil && c.Type == "http-01" {
			challenge = c
			break
		}
	}
	if challenge == nil {
		return "", fmt.Errorf("authorization %s did not provide http-01 challenge", authzURL)
	}

	if !validACMEToken(challenge.Token) {
		return "", errors.New("acme provided an invalid http-01 token")
	}
	keyAuth, err := client.HTTP01ChallengeResponse(challenge.Token)
	if err != nil {
		return "", fmt.Errorf("build challenge response for %s: %w", authzURL, err)
	}
	tokenPath := filepath.Join(dir.path, challenge.Token)
	if createErr := createACMEToken(tokenPath, keyAuth, dir.uid, dir.gid); createErr != nil {
		return "", fmt.Errorf("write challenge token %s: %w", tokenPath, createErr)
	}
	if _, acceptErr := client.Accept(ctx, challenge); acceptErr != nil {
		return tokenPath, fmt.Errorf("accept challenge for %s: %w", authzURL, acceptErr)
	}
	if _, waitErr := client.WaitAuthorization(ctx, authz.URI); waitErr != nil {
		return tokenPath, fmt.Errorf("wait authorization %s: %w", authzURL, waitErr)
	}
	return tokenPath, nil
}

func finalizeACMEPair(ctx context.Context, client *acme.Client, orderURI, host string) ([]byte, []byte, error) {
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate certificate private key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: host},
		DNSNames: []string{host},
	}, certKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create csr: %w", err)
	}

	order, err := client.WaitOrder(ctx, orderURI)
	if err != nil {
		return nil, nil, fmt.Errorf("wait order readiness: %w", err)
	}

	derCerts, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return nil, nil, fmt.Errorf("finalize order and fetch certificate: %w", err)
	}
	if len(derCerts) == 0 {
		return nil, nil, errors.New("acme returned empty certificate chain")
	}

	certPEM := make([]byte, 0, len(derCerts)*1200)
	for _, der := range derCerts {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(certKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

type acmePublishEffects struct {
	installPair  func([]managedFile) error
	installLinks func(string, time.Time) error
	grantAccess  func(acmeOutput, *log.Logger)
	reloadMail   func(*log.Logger, *log.Logger, string, string) error
	deploy       func(Options) error
}

func publishACMEPair(
	opts LetsEncryptOptions,
	output acmeOutput,
	logs *app.LoggerSet,
	pair acmePair,
	effects acmePublishEffects,
) error {
	host, certPath, keyPath := output.host, output.cert, output.key
	opsLog, errLog := logs.Ops, logs.Error
	files := []managedFile{
		{path: certPath, data: pair.cert, mode: 0o644, uid: -1, gid: -1},
		{path: keyPath, data: pair.key, mode: 0o600, uid: -1, gid: -1},
	}
	if err := effects.installPair(files); err != nil {
		return fmt.Errorf("publish issued certificate and key: %w", err)
	}

	if output.defaultLayout {
		if err := effects.installLinks(host, output.now); err != nil {
			return err
		}
	}
	opsLog.Printf("saved letsencrypt certificate host=%q cert=%q key=%q", host, certPath, keyPath)

	// Set ACLs for postfix user if not disabled
	if !opts.NoPostfixACL {
		effects.grantAccess(output, errLog)
	}

	// Check if postfix config references the cert/key and reload if needed
	if err := effects.reloadMail(opsLog, errLog, certPath, keyPath); err != nil {
		// This is already handled as a warning inside checkAndReloadPostfix, so just log
		errLog.Printf("postfix reload check error: %v", err)
	}

	if !opts.Deploy {
		return nil
	}

	reload := opts.Reload
	reload.TLSCertSource = certPath
	reload.TLSKeySource = keyPath
	if err := effects.deploy(reload); err != nil {
		return fmt.Errorf("deploy certificate to running webd: %w", err)
	}
	opsLog.Printf("deployed letsencrypt certificate host=%q", host)
	return nil
}

func grantACMEPostfixAccess(output acmeOutput, errLog *log.Logger) {
	keyDir := filepath.Dir(output.key)
	if err := setPostfixDirACL(keyDir); err != nil {
		errLog.Printf("warning: failed to set postfix directory ACL on %s: %v", keyDir, err)
	}
	if err := setPostfixKeyACL(output.key); err != nil {
		errLog.Printf("warning: failed to set postfix key ACL on %s: %v", output.key, err)
	}
}

func validateLetsEncryptOptions(opts LetsEncryptOptions) error {
	if host := strings.TrimSpace(opts.Host); host != "" {
		if err := validateACMEHost(strings.TrimSuffix(host, ".")); err != nil {
			return err
		}
	}
	if email := strings.TrimSpace(opts.Email); email != "" {
		parsed, err := mail.ParseAddress(email)
		if err != nil || parsed.Address != email {
			return fmt.Errorf("invalid acme contact email %q", email)
		}
	}
	directory, err := url.Parse(strings.TrimSpace(opts.DirectoryURL))
	if err != nil || directory.Hostname() == "" || directory.User != nil || directory.Fragment != "" ||
		(directory.Scheme != "https" && directory.Scheme != "http") {
		return errors.New("acme directory url must be an absolute http or https url without credentials or fragment")
	}
	if pathErr := validateChallengeDir(opts.ChallengeDir); pathErr != nil {
		return pathErr
	}
	return validateACMEPaths(opts)
}

func validateACMEPaths(opts LetsEncryptOptions) error {
	certPath, keyPath, _, err := resolveLetsEncryptOutputPaths(
		"example.test",
		opts.CertPath,
		opts.KeyPath,
		time.Time{},
	)
	if err != nil {
		return err
	}
	if filepath.Clean(certPath) == filepath.Clean(keyPath) || strings.ContainsAny(certPath+keyPath, "\x00\r\n") {
		return errors.New("certificate and key must use distinct valid paths")
	}
	if strings.TrimSpace(opts.Reload.RunUser) == "" {
		return errors.New("reload run-user must not be empty")
	}
	if opts.Deploy {
		if err := validateRunTLSDirs(opts.Reload); err != nil {
			return err
		}
		if opts.Reload.ConfigSource == "" || opts.Reload.ConfigDest == "" {
			return errors.New("reload config source and destination must not be empty")
		}
	}
	return nil
}

func validateACMEHost(host string) error {
	if len(host) == 0 || len(host) > 253 {
		return fmt.Errorf("invalid acme host %q", host)
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid acme host %q", host)
		}
		for _, c := range label {
			if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-", c) {
				return fmt.Errorf("invalid acme host %q", host)
			}
		}
	}
	return nil
}

func validateChallengeDir(path string) error {
	if !strings.HasPrefix(filepath.Clean(path), "/run/") || strings.ContainsAny(path, "\x00\r\n") {
		return fmt.Errorf("acme challenge dir must be under /run: %s", path)
	}
	return nil
}

func validACMEToken(token string) bool {
	if token == "" {
		return false
	}
	for _, c := range token {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_", c) {
			return false
		}
	}
	return true
}

func createACMEToken(path, content string, _, gid int) (result error) {
	//nolint:gosec // The operator-selected /run directory and a validated HTTP-01 token form this path.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create acme challenge: %w", err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			result = errors.Join(result, fmt.Errorf("close acme challenge: %w", err))
		}
		if result != nil {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				result = errors.Join(result, fmt.Errorf("remove incomplete acme challenge: %w", err))
			}
		}
	}()
	if _, err := f.WriteString(content); err != nil {
		return fmt.Errorf("write acme challenge: %w", err)
	}
	if err := f.Chown(0, gid); err != nil {
		return fmt.Errorf("chown acme challenge: %w", err)
	}
	if err := f.Chmod(0o640); err != nil {
		return fmt.Errorf("chmod acme challenge: %w", err)
	}
	return nil
}

func ensureChallengeDir(path string, _, gid int) error {
	clean := filepath.Clean(path)
	if err := validateChallengeDir(clean); err != nil {
		return err
	}
	if err := ensureOwnedDir(clean, 0, gid); err != nil {
		return fmt.Errorf("prepare acme challenge dir %s: %w", clean, err)
	}
	return nil
}

var localFQDNResolver = localFQDN

func localFQDN() (string, error) {
	hostname, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("resolve local hostname: %w", err)
	}
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		return "", fmt.Errorf("local hostname is empty")
	}
	if strings.Contains(hostname, ".") {
		return hostname, nil
	}

	cname, err := net.LookupCNAME(hostname)
	if err == nil {
		fqdn := strings.TrimSuffix(strings.TrimSpace(cname), ".")
		if fqdn != "" {
			return fqdn, nil
		}
	}

	return hostname, nil
}

func defaultACMEEmailForHost(host string) string {
	h := strings.TrimSuffix(strings.TrimSpace(host), ".")
	i := strings.IndexByte(h, '.')
	if i < 0 || i+1 >= len(h) {
		return ""
	}
	domain := h[i+1:]
	if domain == "" {
		return ""
	}
	return "it@" + domain
}

const (
	acmeCertsBase = "/etc/pki/tls/certs"
	acmeKeysBase  = "/etc/pki/tls/private"
)

func resolveLetsEncryptOutputPaths(host, certPath, keyPath string, now time.Time) (string, string, bool, error) {
	trimmedCert := strings.TrimSpace(certPath)
	trimmedKey := strings.TrimSpace(keyPath)

	if trimmedCert != "" && trimmedKey != "" {
		return trimmedCert, trimmedKey, false, nil
	}
	if trimmedCert == "" && trimmedKey == "" {
		fqdn := strings.TrimSuffix(strings.TrimSpace(host), ".")
		if fqdn == "" {
			return "", "", false, fmt.Errorf("resolve default cert/key paths: host is empty")
		}
		dateDir := now.Format("2006-01-02")
		cert := filepath.Join(acmeCertsBase, fqdn, dateDir, fqdn+".crt")
		key := filepath.Join(acmeKeysBase, fqdn, dateDir, fqdn+".key")
		return cert, key, true, nil
	}

	if trimmedCert == "" {
		return "", "", false, fmt.Errorf("--cert-path must be provided when --key-path is set")
	}
	return "", "", false, fmt.Errorf("--key-path must be provided when --cert-path is set")
}

type acmeLink struct {
	path, target string
}

type acmeDefaultLayout struct {
	certDir, keyDir string
	links           []acmeLink
}

func planACMEDefaultLayout(host string, now time.Time) (acmeDefaultLayout, error) {
	fqdn := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if fqdn == "" {
		return acmeDefaultLayout{}, fmt.Errorf("create default letsencrypt symlinks: host is empty")
	}
	short := fqdn
	if i := strings.IndexByte(fqdn, '.'); i > 0 {
		short = fqdn[:i]
	}
	dateDir := now.Format("2006-01-02")

	return acmeDefaultLayout{
		certDir: filepath.Join(acmeCertsBase, fqdn, dateDir),
		keyDir:  filepath.Join(acmeKeysBase, fqdn, dateDir),
		links: []acmeLink{
			{path: filepath.Join(acmeCertsBase, fqdn, "current"), target: dateDir},
			{path: filepath.Join(acmeKeysBase, fqdn, "current"), target: dateDir},
			{path: filepath.Join(acmeCertsBase, "self"), target: fqdn},
			{path: filepath.Join(acmeKeysBase, "self"), target: fqdn},
			{path: filepath.Join(acmeCertsBase, "self.crt"), target: filepath.Join("self", "current", fqdn+".crt")},
			{path: filepath.Join(acmeKeysBase, "self.key"), target: filepath.Join("self", "current", fqdn+".key")},
			{path: filepath.Join(acmeCertsBase, fqdn+".crt"), target: "self.crt"},
			{path: filepath.Join(acmeKeysBase, fqdn+".key"), target: "self.key"},
			{path: filepath.Join(acmeCertsBase, short+".crt"), target: "self.crt"},
			{path: filepath.Join(acmeKeysBase, short+".key"), target: "self.key"},
		},
	}, nil
}

func ensureLetsEncryptDefaultSymlinks(host string, now time.Time) error {
	layout, err := planACMEDefaultLayout(host, now)
	if err != nil {
		return err
	}
	//nolint:gosec // The dated certificate directory must be traversable by consumers.
	if err := os.MkdirAll(layout.certDir, 0o755); err != nil {
		return fmt.Errorf("create cert dated dir: %w", err)
	}
	if err := os.MkdirAll(layout.keyDir, 0o700); err != nil {
		return fmt.Errorf("create key dated dir: %w", err)
	}
	for _, link := range layout.links {
		dirMode := os.FileMode(0o755)
		if strings.HasPrefix(link.path, acmeKeysBase+string(filepath.Separator)) {
			dirMode = 0o700
		}
		if err := ensureSymlink(link.path, link.target, dirMode); err != nil {
			return err
		}
	}
	return nil
}

func ensureSymlink(path, target string, dirMode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return fmt.Errorf("create symlink directory for %s: %w", path, err)
	}
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("cannot replace non-symlink path %s", path)
		}
		existingTarget, readErr := os.Readlink(path)
		if readErr == nil && existingTarget == target {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("lstat %s: %w", path, err)
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("generate temp symlink suffix for %s: %w", path, err)
	}
	// Create a temporary symlink then atomically rename it over the destination.
	// This avoids the TOCTOU window between removing the old symlink and creating
	// the new one: os.Rename is atomic on Linux and macOS (same filesystem).
	tmpPath := fmt.Sprintf("%s.symtmp-%s", path, hex.EncodeToString(rnd[:]))
	if err := os.Symlink(target, tmpPath); err != nil {
		return fmt.Errorf("create temp symlink for %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("atomic replace symlink %s -> %s: %w", path, target, err)
	}
	return nil
}

func withACMEService(systemctl func(...string) (string, error), ready, issue func() error) (result error) {
	state, err := systemctl("show", "--property=ActiveState", "--value", "webd.service")
	if err != nil {
		return fmt.Errorf("inspect webd service before acme: %w", err)
	}
	switch strings.TrimSpace(state) {
	case "active":
		return issue()
	case "inactive", "failed":
	default:
		return fmt.Errorf("cannot start webd for acme from state %q", strings.TrimSpace(state))
	}
	if _, err := systemctl("start", "webd.service"); err != nil {
		return fmt.Errorf("start webd for acme: %w", err)
	}
	defer func() {
		if _, err := systemctl("stop", "webd.service"); err != nil {
			result = errors.Join(result, fmt.Errorf("stop webd started for acme: %w", err))
		}
	}()
	if err := ready(); err != nil {
		return err
	}
	return issue()
}

func waitForACMEHTTP() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	dialer := net.Dialer{Timeout: time.Second}
	for {
		conn, err := dialer.DialContext(ctx, "tcp", "127.0.0.1:80")
		if err == nil {
			if closeErr := conn.Close(); closeErr != nil {
				return fmt.Errorf("close readiness probe: %w", closeErr)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("webd did not start listening on http port 80: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// checkAndReloadPostfix checks if postfix configuration references the given
// certificate or key paths. If so, reloads the postfix service.
func checkAndReloadPostfix(opsLog, errLog *log.Logger, certPath, keyPath string) error {
	const postfixConfigPath = "/etc/postfix/main.cf"

	// Check if postfix config file exists
	postfixConfig, err := os.ReadFile(postfixConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			// Postfix not configured, nothing to do
			return nil
		}
		// If there's a read error, log a warning but don't fail
		errLog.Printf("warning: could not read postfix config %s: %v", postfixConfigPath, err)
		return nil
	}

	configStr := string(postfixConfig)
	certReferenced := strings.Contains(configStr, certPath)
	keyReferenced := strings.Contains(configStr, keyPath)

	if !certReferenced && !keyReferenced {
		// Postfix config doesn't reference these cert/key paths
		return nil
	}

	opsLog.Printf("postfix config references new cert/key cert=%v key=%v", certReferenced, keyReferenced)

	// Reload postfix service
	cmd := exec.Command("systemctl", "reload", "postfix")
	if output, err := cmd.CombinedOutput(); err != nil {
		// Log as warning but don't fail the letsencrypt operation
		errLog.Printf("warning: postfix reload failed: %v\noutput: %s", err, string(output))
		return nil
	}

	opsLog.Printf("postfix service reloaded")
	return nil
}
