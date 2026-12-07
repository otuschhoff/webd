package server

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestNewCertReloaderBootstrapsOnlyWhenBothAbsent(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name            string
		hasCert, hasKey bool
	}{
		{name: "both absent"},
		{name: "only cert", hasCert: true},
		{name: "only key", hasKey: true},
		{name: "malformed pair", hasCert: true, hasKey: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
			for name, present := range map[string]bool{certPath: tc.hasCert, keyPath: tc.hasKey} {
				if present {
					if err := os.WriteFile(name, []byte("not PEM"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			cr, err := newCertReloader(certPath, keyPath)
			if tc.hasCert || tc.hasKey {
				if err == nil {
					t.Fatal("incomplete or malformed pair was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			cert, err := cr.GetCertificate(nil)
			if err != nil || len(cert.Certificate) == 0 {
				t.Fatalf("bootstrap certificate not available: %v", err)
			}
			if !cr.AllowsHost("localhost") || !cr.AllowsHost("127.0.0.1") {
				t.Fatal("bootstrap certificate should allow localhost and 127.0.0.1")
			}
			if cr.AllowsHost("evil.example") {
				t.Fatal("bootstrap certificate must not allow unrelated host")
			}
		})
	}
}

func TestCertReloaderKeepsPublishedCertificateOnError(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	fixture := httptest.NewTLSServer(nil)
	t.Cleanup(fixture.Close)
	pair := fixture.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	if writeErr := os.WriteFile(certPath, certPEM, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if writeErr := os.WriteFile(keyPath, keyPEM, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	reloader, err := newCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("load fixture certificate: %v", err)
	}
	before, err := reloader.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Certificate) == 0 {
		t.Fatal("loaded certificate has no leaf")
	}
	if writeErr := os.WriteFile(certPath, []byte("not a PEM block"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if reloadErr := reloader.Reload(); reloadErr == nil {
		t.Fatal("reload of incomplete pair succeeded")
	}
	after, err := reloader.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatal("failed reload replaced the loaded certificate")
	}
}
