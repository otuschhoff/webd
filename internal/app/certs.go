// Package app provides shared logging, schema, version, and TLS certificate helpers.
package app

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

const pemCertificateBlockType = "CERTIFICATE"

// ErrNoPEMCertificates reports that PEM input contained no CERTIFICATE blocks.
var ErrNoPEMCertificates = errors.New("no CERTIFICATE blocks found in PEM data")

// ParseCertificatesFromPEM parses all CERTIFICATE PEM blocks in order.
func ParseCertificatesFromPEM(pemBytes []byte) ([]*x509.Certificate, error) {
	remaining := pemBytes
	certs := make([]*x509.Certificate, 0, 2)
	for len(remaining) > 0 {
		var block *pem.Block
		block, remaining = pem.Decode(remaining)
		if block == nil {
			break
		}
		if block.Type != pemCertificateBlockType {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PEM certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, ErrNoPEMCertificates
	}
	return certs, nil
}

// LoadTrustedCertPool reads PEM certificates from certPath and appends them to
// a copy of the system certificate pool (or an empty pool if unavailable).
func LoadTrustedCertPool(certPath string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(certPath) //nolint:gosec // Caller supplies operator-configured CA certificate path.
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", certPath, err)
	}

	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if ok := pool.AppendCertsFromPEM(pemBytes); !ok {
		return nil, fmt.Errorf("%s: %w", certPath, ErrNoPEMCertificates)
	}
	return pool, nil
}
