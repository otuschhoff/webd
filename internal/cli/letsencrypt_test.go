package cli

import (
	"bytes"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"webd/internal/app"
)

func TestRunLetsEncryptValidatesBeforeEffects(t *testing.T) {
	t.Parallel()

	opts := defaultLetsEncryptOptions()
	opts.Host = " *.example.test. "
	opts.DirectoryURL = "invalid"
	var logs bytes.Buffer
	err := runLetsEncrypt(&logs, opts)
	if err == nil || err.Error() != `invalid acme host "*.example.test"` {
		t.Fatalf("run error = %v, want host validation first", err)
	}
	if logs.Len() != 0 {
		t.Fatalf("unexpected output before validation: %q", logs.String())
	}
}

func TestPublishACMEPairStopsOnInstallFailure(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "host.crt"), filepath.Join(dir, "host.key")
	if err := os.WriteFile(certPath, []byte("old cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A directory at the key destination fails staging without needing root.
	if err := os.Mkdir(keyPath, 0o700); err != nil {
		t.Fatal(err)
	}
	var messages bytes.Buffer
	logger := log.New(&messages, "", 0)
	err := publishACMEPair(
		defaultLetsEncryptOptions(),
		acmeOutput{host: "mail.example.test", cert: certPath, key: keyPath, defaultLayout: true},
		&app.LoggerSet{Ops: logger, Error: logger},
		acmePair{cert: []byte("new cert"), key: []byte("new key")},
		acmePublishEffects{installPair: func(files []managedFile) error {
			return installManagedFiles(files, nil, nil)
		}},
	)
	assertCLIError(t, err, "publish issued certificate and key: stage ")
	assertCLIError(t, err, string(filepath.Separator)+filepath.Base(keyPath)+": destination is not a regular file")
	assertCLIError(t, err, "not a regular file")
	if messages.Len() != 0 {
		t.Fatalf("unexpected output after failed installation: %q", messages.String())
	}
	got, err := fs.ReadFile(os.DirFS(dir), "host.crt")
	if err != nil || string(got) != "old cert" {
		t.Fatalf("certificate after failed install = %q, err = %v", got, err)
	}
}

func TestResolveACMEHost(t *testing.T) {
	t.Parallel()

	t.Run("explicit host bypasses lookup", func(t *testing.T) {
		t.Parallel()
		host, err := resolveACMEHost(" Mail.example.test. ", func() (string, error) {
			t.Fatal("looked up a local hostname for an explicit host")
			return "", nil
		})
		if err != nil || host != "Mail.example.test" {
			t.Fatalf("host = %q, err = %v", host, err)
		}
	})
	t.Run("fallback normalizes host", func(t *testing.T) {
		t.Parallel()
		host, err := resolveACMEHost("", func() (string, error) { return " mail.example.test. ", nil })
		if err != nil || host != "mail.example.test" {
			t.Fatalf("host = %q, err = %v", host, err)
		}
	})
	t.Run("lookup failure remains wrapped", func(t *testing.T) {
		t.Parallel()
		cause := errors.New("lookup failed")
		_, err := resolveACMEHost("", func() (string, error) { return "", cause })
		if !errors.Is(err, cause) || err.Error() != "resolve local fqdn: lookup failed" {
			t.Fatalf("unexpected lookup error: %v", err)
		}
	})
}

func TestPublishACMEPairEffectOrder(t *testing.T) {
	t.Parallel()

	const (
		savedLog = `saved letsencrypt certificate host="mail.example.test" cert="host.crt" key="host.key"`
		mailLog  = "postfix reload check error: mail check failed"
	)
	linksErr := errors.New("links failed")
	deployErr := errors.New("deploy failed")
	for _, tt := range []struct {
		name                string
		defaults, deploy    bool
		noACL               bool
		linkErr, wantErr    error
		wantErrText         string
		wantSteps, wantLogs []string
	}{
		{
			name: "default layout and deployment", defaults: true, deploy: true, wantErr: deployErr,
			wantErrText: "deploy certificate to running webd: deploy failed",
			wantSteps:   []string{"pair", "links", "acl", "mail", "deploy"},
			wantLogs:    []string{savedLog, mailLog},
		},
		{
			name: "custom layout without acl or deployment", noACL: true,
			wantSteps: []string{"pair", "mail"},
			wantLogs:  []string{savedLog, mailLog},
		},
		{
			name: "failed links stop later effects", defaults: true, deploy: true,
			linkErr: linksErr, wantErr: linksErr, wantErrText: "links failed", wantSteps: []string{"pair", "links"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			output := acmeOutput{
				host: "mail.example.test", cert: "host.crt", key: "host.key",
				defaultLayout: tt.defaults, now: time.Date(2026, 2, 3, 0, 0, 0, 0, time.UTC),
			}
			opts := defaultLetsEncryptOptions()
			opts.NoPostfixACL, opts.Deploy = tt.noACL, tt.deploy
			pair := acmePair{cert: []byte("cert"), key: []byte("key")}
			var steps []string
			var messages bytes.Buffer
			logger := log.New(&messages, "", 0)
			effects := acmePublishEffects{
				installPair: func(files []managedFile) error {
					steps = append(steps, "pair")
					assertACMEPairFiles(t, output, pair, files)
					return nil
				},
				installLinks: func(host string, now time.Time) error {
					steps = append(steps, "links")
					if host != output.host || !now.Equal(output.now) {
						t.Errorf("link inputs = %q, %v", host, now)
					}
					return tt.linkErr
				},
				grantAccess: func(acmeOutput, *log.Logger) { steps = append(steps, "acl") },
				reloadMail: func(_, _ *log.Logger, cert, key string) error {
					steps = append(steps, "mail")
					if cert != output.cert || key != output.key {
						t.Errorf("mail paths = %q, %q", cert, key)
					}
					return errors.New("mail check failed")
				},
				deploy: func(reload Options) error {
					steps = append(steps, "deploy")
					if reload.TLSCertSource != output.cert || reload.TLSKeySource != output.key {
						t.Errorf("deployment paths = %q, %q", reload.TLSCertSource, reload.TLSKeySource)
					}
					return deployErr
				},
			}
			err := publishACMEPair(opts, output, &app.LoggerSet{Ops: logger, Error: logger}, pair, effects)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if err != nil && err.Error() != tt.wantErrText {
				t.Errorf("error text = %q, want %q", err.Error(), tt.wantErrText)
			}
			if !slices.Equal(steps, tt.wantSteps) {
				t.Errorf("steps = %v, want %v", steps, tt.wantSteps)
			}
			if got, want := strings.TrimSuffix(messages.String(), "\n"), strings.Join(tt.wantLogs, "\n"); got != want {
				t.Errorf("logs = %q, want %q", got, want)
			}
		})
	}
}

func assertACMEPairFiles(t *testing.T, output acmeOutput, pair acmePair, files []managedFile) {
	t.Helper()
	if len(files) != 2 {
		t.Fatalf("managed files = %d, want 2", len(files))
	}
	if files[0].path != output.cert || !bytes.Equal(files[0].data, pair.cert) || files[0].mode != 0o644 {
		t.Error("unexpected managed certificate path, content or mode")
	}
	if files[1].path != output.key || !bytes.Equal(files[1].data, pair.key) || files[1].mode != 0o600 {
		t.Error("unexpected managed key path, content or mode")
	}
	for _, file := range files {
		if file.uid != -1 || file.gid != -1 {
			t.Errorf("unexpected managed ownership for %q: %d:%d", file.path, file.uid, file.gid)
		}
	}
}

func TestResolveLetsEncryptOutputPaths(t *testing.T) {
	t.Parallel()

	date := time.Date(2026, 2, 3, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name, host, cert, key string
		wantCert, wantKey     string
		useDefaults           bool
		wantErr               string
	}{
		{
			name: "default dated paths", host: " mail.example.test. ",
			wantCert:    "/etc/pki/tls/certs/mail.example.test/2026-02-03/mail.example.test.crt",
			wantKey:     "/etc/pki/tls/private/mail.example.test/2026-02-03/mail.example.test.key",
			useDefaults: true,
		},
		{name: "custom pair", cert: " custom.crt ", key: " custom.key ", wantCert: "custom.crt", wantKey: "custom.key"},
		{name: "missing key", cert: "custom.crt", wantErr: "--key-path must be provided"},
		{name: "missing cert", key: "custom.key", wantErr: "--cert-path must be provided"},
		{name: "empty default host", wantErr: "host is empty"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cert, key, defaults, err := resolveLetsEncryptOutputPaths(tt.host, tt.cert, tt.key, date)
			if tt.wantErr != "" {
				assertCLIError(t, err, tt.wantErr)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cert != tt.wantCert || key != tt.wantKey || defaults != tt.useDefaults {
				t.Errorf("cert/key/defaults = %q, %q, %t; want %q, %q, %t",
					cert, key, defaults, tt.wantCert, tt.wantKey, tt.useDefaults)
			}
		})
	}
}

func TestPlanACMEDefaultLayout(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 2, 3, 0, 0, 0, 0, time.UTC)
	layout, err := planACMEDefaultLayout(" mail.example.test. ", now)
	if err != nil {
		t.Fatal(err)
	}
	const (
		cert = "/etc/pki/tls/certs/"
		key  = "/etc/pki/tls/private/"
		host = "mail.example.test"
		date = "2026-02-03"
	)
	want := []acmeLink{
		{path: cert + host + "/current", target: date},
		{path: key + host + "/current", target: date},
		{path: cert + "self", target: host},
		{path: key + "self", target: host},
		{path: cert + "self.crt", target: "self/current/" + host + ".crt"},
		{path: key + "self.key", target: "self/current/" + host + ".key"},
		{path: cert + host + ".crt", target: "self.crt"},
		{path: key + host + ".key", target: "self.key"},
		{path: cert + "mail.crt", target: "self.crt"},
		{path: key + "mail.key", target: "self.key"},
	}
	if layout.certDir != cert+host+"/"+date || layout.keyDir != key+host+"/"+date {
		t.Errorf("unexpected dated directories: %q, %q", layout.certDir, layout.keyDir)
	}
	if !slices.Equal(layout.links, want) {
		t.Errorf("links = %v, want %v", layout.links, want)
	}
}

// --- ensureSymlink tests ---

// TestEnsureSymlink_Create verifies that ensureSymlink creates a new symlink
// when none exists at the destination path.
func TestEnsureSymlink_Create(t *testing.T) {
	dir := t.TempDir()
	target := "real.txt"
	linkPath := filepath.Join(dir, "link")

	// Create the real file so EvalSymlinks works if needed elsewhere, but
	// ensureSymlink itself does not require the target to exist.
	if err := os.WriteFile(filepath.Join(dir, target), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := ensureSymlink(linkPath, target, 0o750); err != nil {
		t.Fatalf("ensureSymlink create: %v", err)
	}

	got, err := os.Readlink(linkPath)
	if err != nil {
		t.Fatalf("Readlink: %v", err)
	}
	if got != target {
		t.Errorf("symlink target: want %q, got %q", target, got)
	}
}

// TestEnsureSymlink_Idempotent verifies that calling ensureSymlink a second
// time with the same target is a no-op and returns nil.
func TestEnsureSymlink_Idempotent(t *testing.T) {
	dir := t.TempDir()
	target := "real.txt"
	linkPath := filepath.Join(dir, "link")

	if err := os.WriteFile(filepath.Join(dir, target), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureSymlink(linkPath, target, 0o750); err != nil {
		t.Fatalf("first call: %v", err)
	}
	if err := ensureSymlink(linkPath, target, 0o750); err != nil {
		t.Fatalf("second (idempotent) call: %v", err)
	}

	got, err := os.Readlink(linkPath)
	if err != nil {
		t.Fatal(err)
	}
	if got != target {
		t.Errorf("want %q, got %q", target, got)
	}
}

// TestEnsureSymlink_UpdateExisting_IsAtomic is the regression test for the
// TOCTOU vulnerability fixed in commit 8361183. The old code did
// os.Remove(path) followed by os.Symlink(target, path), leaving a window where
// the path did not exist. The new code creates a temp symlink then calls
// os.Rename (which is atomic on Linux/macOS) to swap it into place.
//
// This test verifies the externally observable result of the fix: an existing
// symlink with a different target is correctly replaced without error.
func TestEnsureSymlink_UpdateExisting_IsAtomic(t *testing.T) {
	dir := t.TempDir()
	oldTarget := "old.txt"
	newTarget := "new.txt"
	linkPath := filepath.Join(dir, "link")

	for _, name := range []string{oldTarget, newTarget} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Create with old target first.
	if err := ensureSymlink(linkPath, oldTarget, 0o750); err != nil {
		t.Fatalf("initial create: %v", err)
	}

	// Now update to new target.
	if err := ensureSymlink(linkPath, newTarget, 0o750); err != nil {
		t.Fatalf("update: %v", err)
	}

	got, err := os.Readlink(linkPath)
	if err != nil {
		t.Fatal(err)
	}
	if got != newTarget {
		t.Errorf("after update want %q, got %q", newTarget, got)
	}
}

// TestEnsureSymlink_NoTempFileLeftOnSuccess verifies that no temporary
// ".symtmpNNN" artefact is left in the directory after a successful call.
func TestEnsureSymlink_NoTempFileLeftOnSuccess(t *testing.T) {
	dir := t.TempDir()
	target := "real.txt"
	linkPath := filepath.Join(dir, "link")

	if err := os.WriteFile(filepath.Join(dir, target), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureSymlink(linkPath, target, 0o750); err != nil {
		t.Fatalf("ensureSymlink: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".symtmp") {
			t.Errorf("unexpected temp artefact left behind: %s", e.Name())
		}
	}
}

// TestEnsureSymlink_BlocksNonSymlinkReplacement checks that ensureSymlink
// refuses to replace a regular file (or directory) at the destination path.
func TestEnsureSymlink_BlocksNonSymlinkReplacement(t *testing.T) {
	dir := t.TempDir()
	linkPath := filepath.Join(dir, "notasymlink")

	// Create a regular file at the link path.
	if err := os.WriteFile(linkPath, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := ensureSymlink(linkPath, "other.txt", 0o750)
	if err == nil {
		t.Fatal("expected error when destination is a regular file, got nil")
	}
	if !strings.Contains(err.Error(), "cannot replace non-symlink") {
		t.Errorf("unexpected error message: %v", err)
	}
}

// TestEnsureSymlink_CreatesParentDirs verifies that missing parent directories
// are created automatically.
func TestEnsureSymlink_CreatesParentDirs(t *testing.T) {
	dir := t.TempDir()
	linkPath := filepath.Join(dir, "a", "b", "c", "link")

	if err := ensureSymlink(linkPath, "target.txt", 0o700); err != nil {
		t.Fatalf("ensureSymlink with missing parents: %v", err)
	}

	if _, err := os.Lstat(linkPath); errors.Is(err, os.ErrNotExist) {
		t.Error("symlink was not created")
	}
}
