package app

import (
	"crypto/x509"
	"fmt"
	"net"
	"strings"
)

// VerifyCertificateHostname accepts normal SAN-based matches and falls back to
// legacy Common Name matching only when the certificate has no SANs at all.
func VerifyCertificateHostname(cert *x509.Certificate, hostname string) error {
	err := verifyHostnameWithLegacyCN(cert, hostname)
	if err == nil {
		return nil
	}
	// Allow loopback backends addressed by IP to validate against localhost
	// certs (common for local-only services and dev setups).
	if isLoopbackIPHostname(hostname) {
		if fallbackErr := verifyHostnameWithLegacyCN(cert, "localhost"); fallbackErr == nil {
			return nil
		}
	}
	return err
}

func verifyHostnameWithLegacyCN(cert *x509.Certificate, hostname string) error {
	err := cert.VerifyHostname(hostname)
	if err == nil {
		return nil
	}
	if certificateHasSANs(cert) {
		return fmt.Errorf("verify certificate hostname %q: %w", hostname, err)
	}

	commonName := strings.TrimSpace(cert.Subject.CommonName)
	if commonName == "" || !legacyCommonNameMatchesHost(commonName, hostname) {
		return fmt.Errorf("verify certificate hostname %q: %w", hostname, err)
	}
	return nil
}

func isLoopbackIPHostname(hostname string) bool {
	ip := net.ParseIP(strings.TrimSpace(hostname))
	return ip != nil && ip.IsLoopback()
}

func certificateHasSANs(cert *x509.Certificate) bool {
	return len(cert.DNSNames) > 0 || len(cert.EmailAddresses) > 0 || len(cert.IPAddresses) > 0 || len(cert.URIs) > 0
}

func legacyCommonNameMatchesHost(commonName, hostname string) bool {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	pattern := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(commonName)), ".")
	if host == "" || pattern == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		return false
	}
	if pattern == host {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	suffix := pattern[1:]
	if !strings.HasSuffix(host, suffix) {
		return false
	}
	leftmost := strings.TrimSuffix(host, suffix)
	if strings.Contains(leftmost, ".") {
		return false
	}
	return leftmost != ""
}
