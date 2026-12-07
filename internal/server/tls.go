package server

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
	"math/big"
	"os"
	"sync/atomic"
	"time"

	"webd/internal/app"
)

type certReloader struct {
	certPath string
	keyPath  string
	cert     atomic.Pointer[tls.Certificate]
}

func newCertReloader(certPath, keyPath string) (*certReloader, error) {
	cr := &certReloader{certPath: certPath, keyPath: keyPath}
	err := cr.Reload()
	if err == nil {
		return cr, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// Bootstrap only when neither configured directory entry exists.
	_, certErr := os.Lstat(certPath)
	_, keyErr := os.Lstat(keyPath)
	if !errors.Is(certErr, os.ErrNotExist) || !errors.Is(keyErr, os.ErrNotExist) {
		return nil, err
	}
	if bootstrapErr := createTemporarySelfSignedCert(cr); bootstrapErr != nil {
		return nil, fmt.Errorf("create temporary self-signed cert: %w", bootstrapErr)
	}
	return cr, nil
}

func (c *certReloader) Reload() error {
	loaded, err := tls.LoadX509KeyPair(c.certPath, c.keyPath)
	if err != nil {
		return fmt.Errorf("load tls cert/key: %w (cert=%s key=%s; ensure cert PEM starts with the leaf certificate, followed by intermediates, and that the private key matches the leaf cert)", err, c.certPath, c.keyPath)
	}
	if loaded.Leaf == nil && len(loaded.Certificate) > 0 {
		leaf, parseErr := x509.ParseCertificate(loaded.Certificate[0])
		if parseErr != nil {
			return fmt.Errorf("parse leaf tls cert: %w", parseErr)
		}
		loaded.Leaf = leaf
	}
	c.cert.Store(&loaded)
	return nil
}

func (c *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	loaded := c.cert.Load()
	if loaded == nil {
		return nil, fmt.Errorf("tls certificate is not loaded")
	}
	return loaded, nil
}

func (c *certReloader) AllowsHost(hostname string) bool {
	if c == nil {
		return false
	}
	loaded := c.cert.Load()
	if loaded == nil || loaded.Leaf == nil {
		return false
	}
	return app.VerifyCertificateHostname(loaded.Leaf, hostname) == nil
}

// createTemporarySelfSignedCert generates a temporary self-signed certificate
// for ACME-only mode when cert files don't exist yet.
func createTemporarySelfSignedCert(cr *certReloader) error {
	// Generate a new ECDSA key pair
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate private key: %w", err)
	}

	// Create a self-signed certificate template
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("generate serial number: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "127.0.0.1"},
	}

	// Create the certificate
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privKey.PublicKey, privKey)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}

	// Encode to PEM format
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	keyDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	// Load the certificate into the reloader
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("load temporary cert/key pair: %w", err)
	}
	if tlsCert.Leaf == nil && len(tlsCert.Certificate) > 0 {
		leaf, parseErr := x509.ParseCertificate(tlsCert.Certificate[0])
		if parseErr != nil {
			return fmt.Errorf("parse temporary leaf cert: %w", parseErr)
		}
		tlsCert.Leaf = leaf
	}

	cr.cert.Store(&tlsCert)
	return nil
}
