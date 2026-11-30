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
