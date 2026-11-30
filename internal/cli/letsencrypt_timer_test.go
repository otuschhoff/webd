package cli

import (
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuildLetsEncryptTimerUnitUsesDailyCalendar(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name     string
		input    string
		duration time.Duration
	}{
		{name: "default", input: defaultLetsEncryptTimerOptions().Interval, duration: 24 * time.Hour},
		{name: "explicit hours and minutes", input: " 12H30min ", duration: 12*time.Hour + 30*time.Minute},
		{name: "explicit week", input: "1w", duration: 7 * 24 * time.Hour},
		{name: "explicit months", input: "2m", duration: 60 * 24 * time.Hour},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			duration, err := parseLetsEncryptTimerDuration(tt.input)
			if err != nil || duration != tt.duration {
				t.Fatalf("parse duration %q = %s, %v; want %s", tt.input, duration, err, tt.duration)
			}
			unit := buildLetsEncryptTimerUnit(int64(duration / time.Second))
			for _, line := range []string{"OnCalendar=daily", "Persistent=true", "Unit=webd-letsencrypt-renew.service"} {
				if !strings.Contains(unit, "\n"+line+"\n") {
					t.Errorf("missing line %q in unit:\n%s", line, unit)
				}
			}
			if strings.Contains(unit, "OnBootSec=") || strings.Contains(unit, "OnUnitActiveSec=") {
				t.Errorf("unexpected elapsed schedule:\n%s", unit)
			}
		})
	}
	for _, input := range []string{"", "0d", "1h extra", "5"} {
		t.Run("reject "+input, func(t *testing.T) {
			t.Parallel()
			if _, err := parseLetsEncryptTimerDuration(input); err == nil {
				t.Errorf("duration %q unexpectedly accepted", input)
			}
		})
	}
}

func TestLetsEncryptTimerConfigPersistence(t *testing.T) {
	t.Parallel()

	path := filepath.Join(cliTestDir(t), "timers", "renew.json")
	opts := defaultLetsEncryptTimerOptions()
	opts.Interval = " 12h "
	opts.LetsEncrypt.CertPath = " custom.crt "
	opts.LetsEncrypt.KeyPath = " custom.key "
	initial := letsEncryptTimerConfigFromOptions(opts)
	modified := initial
	modified.Interval = "1w"

	for _, step := range []struct {
		name    string
		cfg     letsEncryptTimerConfig
		replace bool
		changed bool
		wantErr string
		want    string
	}{
		{name: "add", cfg: initial, changed: true, want: "12h"},
		{name: "refuse duplicate add", cfg: modified, wantErr: "already exists", want: "12h"},
		{name: "modify", cfg: modified, replace: true, changed: true, want: "1w"},
		{name: "unchanged modify", cfg: modified, replace: true, want: "1w"},
	} {
		t.Run(step.name, func(t *testing.T) {
			changed, err := writeLetsEncryptTimerConfig(path, step.cfg, step.replace)
			if step.wantErr != "" {
				assertCLIError(t, err, step.wantErr)
			} else if err != nil {
				t.Fatal(err)
			}
			if changed != step.changed {
				t.Errorf("changed = %t, want %t", changed, step.changed)
			}
			got, err := loadLetsEncryptTimerConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if got.Interval != step.want {
				t.Errorf("stored interval = %q, want %q", got.Interval, step.want)
			}
			if got.LetsEncrypt.CertPath != "custom.crt" || got.LetsEncrypt.KeyPath != "custom.key" {
				t.Errorf("stored custom paths = %q, %q", got.LetsEncrypt.CertPath, got.LetsEncrypt.KeyPath)
			}
		})
	}
}

func TestLoadLetsEncryptTimerConfig(t *testing.T) {
	t.Parallel()

	t.Run("fills blanks but defers paired path validation", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(cliTestDir(t), "renew.json")
		writeCLITestFile(t, path, `{"letsencrypt":{"cert_path":"custom.crt"}}`)
		got, err := loadLetsEncryptTimerConfig(path)
		if err != nil {
			t.Fatal(err)
		}

		if got.Interval != "1d" || got.RenewBefore != "10d" {
			t.Errorf("schedule defaults = %q, %q; want 1d, 10d", got.Interval, got.RenewBefore)
		}
		defaults := defaultLetsEncryptOptions()
		if got.LetsEncrypt.DirectoryURL != defaults.DirectoryURL ||
			got.LetsEncrypt.ChallengeDir != defaults.ChallengeDir ||
			got.LetsEncrypt.Reload != defaults.Reload {
			t.Errorf("missing ACME or reload defaults: %+v", got.LetsEncrypt)
		}
		if got.LetsEncrypt.CertPath != "custom.crt" || got.LetsEncrypt.KeyPath != "" {
			t.Errorf("stored cert/key = %q, %q, want cert only", got.LetsEncrypt.CertPath, got.LetsEncrypt.KeyPath)
		}
	})

	t.Run("malformed JSON", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(cliTestDir(t), "renew.json")
		writeCLITestFile(t, path, "{")
		_, err := loadLetsEncryptTimerConfig(path)
		assertCLIError(t, err, "parse "+path)
	})
	t.Run("missing file", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(cliTestDir(t), "missing.json")
		_, err := loadLetsEncryptTimerConfig(path)
		assertCLIError(t, err, "read "+path)
	})
}

func TestReadLeafCertificateNotAfter(t *testing.T) {
	t.Parallel()

	t.Run("first certificate in bundle", func(t *testing.T) {
		t.Parallel()
		expires := time.Date(2026, 2, 3, 0, 0, 0, 0, time.UTC)
		hosts := []string{"mail.example.test"}
		leaf := selfSignedCert(t, hosts, expires.Add(-24*time.Hour), expires)
		other := selfSignedCert(t, hosts, expires, expires.Add(24*time.Hour))
		bundle := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})) +
			string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.Certificate[0]}))
		path := filepath.Join(cliTestDir(t), "bundle.pem")
		writeCLITestFile(t, path, bundle)
		got, err := readLeafCertificateNotAfter(path)
		if err != nil || !got.Equal(expires) {
			t.Errorf("leaf expiry = %s, %v; want %s", got, err, expires)
		}
	})
	t.Run("bundle without a certificate", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(cliTestDir(t), "bundle.pem")
		pemText := pem.EncodeToMemory(&pem.Block{Type: "OTHER", Bytes: []byte("not a certificate")})
		writeCLITestFile(t, path, string(pemText))
		_, err := readLeafCertificateNotAfter(path)
		assertCLIError(t, err, "no PEM certificate found")
	})
}
