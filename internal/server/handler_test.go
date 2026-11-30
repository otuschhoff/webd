package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestProxyTransportTrustPolicies(t *testing.T) {
	t.Parallel()

	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(backend.Close)
	u, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	certPath := writeUpstreamCert(t, backend.Certificate())
	for _, tc := range []struct {
		name      string
		trust     *TrustedCA
		host      string
		wantError string
	}{
		{name: "default trust rejects fixture", host: u.Hostname(), wantError: "unknown authority"},
		{name: "custom roots", trust: &TrustedCA{Name: "fixture", File: certPath}, host: u.Hostname()},
		{name: "leaf pin", trust: &TrustedCA{Name: "fixture", File: certPath, PinCert: true}, host: u.Hostname()},
		{
			name: "pin still verifies hostname", trust: &TrustedCA{Name: "fixture", File: certPath, PinCert: true},
			host: "other.example", wantError: "peer certificate hostname mismatch",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport, err := handleProxyTransport(Handler{
				Protocol: "https", Hostname: tc.host, Port: port, IPv4Addresses: []string{u.Hostname()},
				TrustedCA: tc.trust,
			}, true)
			if err != nil {
				t.Fatal(err)
			}
			tr, ok := transport.(*http.Transport)
			if !ok {
				t.Fatalf("transport = %T, want *http.Transport", transport)
			}
			t.Cleanup(tr.CloseIdleConnections)
			if tr.TLSClientConfig.ServerName != tc.host {
				t.Fatalf("TLS server name = %q, want %q", tr.TLSClientConfig.ServerName, tc.host)
			}
			if tr.TLSClientConfig.ClientSessionCache != nil {
				t.Fatal("upstream transport configured a client session cache")
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, backend.URL, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := tr.RoundTrip(req)
			if resp != nil {
				t.Cleanup(func() { _ = resp.Body.Close() })
			}
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) {
					t.Fatalf("round trip error = %v, want %q", err, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("status = %d, want 204", resp.StatusCode)
			}
		})
	}
}

func writeUpstreamCert(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	f, err := os.CreateTemp(".", ".upstream-cert-*.pem")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(f.Name()); err != nil {
			t.Error(err)
		}
	})
	writeErr := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := errors.Join(writeErr, f.Close()); err != nil {
		t.Fatal(err)
	}
	return f.Name()
}

func TestPinnedUpstreamVerifiesResumedConnection(t *testing.T) {
	t.Parallel()

	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	backend.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	backend.StartTLS()
	t.Cleanup(backend.Close)

	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			ClientSessionCache: tls.NewLRUClientSessionCache(1),
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	err := configureUpstreamTLS(tr, Handler{
		Hostname: "127.0.0.1",
		TrustedCA: &TrustedCA{
			Name: "fixture", File: writeUpstreamCert(t, backend.Certificate()), PinCert: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	verify := tr.TLSClientConfig.VerifyConnection
	if verify == nil || tr.TLSClientConfig.VerifyPeerCertificate != nil {
		t.Fatal("pinning must use the callback that runs on resumed connections")
	}
	verified := make(chan bool, 2)
	tr.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		select {
		case verified <- state.DidResume:
		default:
			return errors.New("unexpected extra verification callback")
		}
		return verify(state)
	}
	ctx, cancel := context.WithTimeout(t.Context(), localTestTimeout)
	defer cancel()
	for _, resume := range []bool{false, true} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, backend.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-verified:
			if got != resume {
				t.Fatalf("verification callback got DidResume = %t, want %t", got, resume)
			}
		default:
			t.Fatal("connection verification was not called")
		}
	}
}

func TestVerifyPinnedPeerRejectsInvalidCertificates(t *testing.T) {
	t.Parallel()

	valid := &x509.Certificate{
		Raw: []byte("pin"), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	expired := *valid
	expired.NotAfter = time.Now().Add(-time.Minute)
	different := *valid
	different.Raw = []byte("not the pin")
	for _, tc := range []struct {
		name string
		peer []*x509.Certificate
		want string
	}{
		{name: "missing", want: "no peer certificates"},
		{name: "expired", peer: []*x509.Certificate{&expired}, want: "not valid at current time"},
		{name: "different leaf", peer: []*x509.Certificate{&different, valid}, want: "does not match pinned certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := verifyPinnedPeer(tc.peer, "", []*x509.Certificate{valid}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("verifyPinnedPeer() = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestProxyTransportReachesConfiguredBackend(t *testing.T) {
	t.Parallel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(backend.Close)
	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	assertConfiguredBackend(t, backendURL)
}

func TestProxyTransportTimesOutWaitingForHeaders(t *testing.T) {
	t.Parallel()

	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(backend.Close)
	transport := testUpstreamTransport(t, backend.URL)
	if transport.ResponseHeaderTimeout != 30*time.Second {
		t.Fatalf("response-header timeout = %v, want 30s", transport.ResponseHeaderTimeout)
	}
	transport.ResponseHeaderTimeout = 100 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), localTestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, backend.URL, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := transport.RoundTrip(req)
	if resp != nil {
		t.Cleanup(func() { _ = resp.Body.Close() })
	}
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() || ctx.Err() != nil {
		t.Fatalf("wanted upstream header timeout before test deadline, got %v", err)
	}
}

func TestDialHandlerSharesDeadlineAndPreservesFailure(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	firstFailure := errors.New("first address failed")
	var firstDeadline time.Time
	calls := 0
	_, err := dialHandler(ctx, func(attempt context.Context, _, _ string) (net.Conn, error) {
		calls++
		deadline, ok := attempt.Deadline()
		if !ok {
			t.Fatal("dial attempt has no deadline")
		}
		if calls == 1 {
			firstDeadline = deadline
			if remaining := time.Until(deadline); remaining > 30*time.Second || remaining < 29*time.Second {
				t.Fatalf("dial budget = %v, want 30s", remaining)
			}
			return nil, firstFailure
		}
		if !deadline.Equal(firstDeadline) {
			t.Fatalf("fallback deadline changed from %v to %v", firstDeadline, deadline)
		}
		cancel()
		return nil, attempt.Err()
	}, "tcp", []string{"127.0.0.1", "127.0.0.2", "127.0.0.3"}, "80")
	if calls != 2 || !errors.Is(err, firstFailure) || !errors.Is(err, context.Canceled) {
		t.Fatalf("dial calls=%d, error=%v; want two calls and both causes", calls, err)
	}
}

func testUpstreamTransport(t *testing.T, backendURL string) *http.Transport {
	t.Helper()
	u, err := url.Parse(backendURL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	transport, err := handleProxyTransport(Handler{
		Protocol:      u.Scheme,
		Hostname:      u.Hostname(),
		Port:          port,
		IPv4Addresses: []string{u.Hostname()},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	httpTransport, ok := transport.(*http.Transport)
	if !ok {
		t.Fatal("proxy is not using an HTTP transport")
	}
	t.Cleanup(httpTransport.CloseIdleConnections)
	return httpTransport
}

func assertConfiguredBackend(t *testing.T, backendURL *url.URL) {
	t.Helper()
	port, err := strconv.Atoi(backendURL.Port())
	if err != nil {
		t.Fatal(err)
	}
	transport, err := handleProxyTransport(Handler{
		Protocol:      "http",
		Hostname:      "upstream.invalid",
		Port:          port,
		IPv4Addresses: []string{backendURL.Hostname()},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport}
	t.Cleanup(client.CloseIdleConnections)
	// A loopback URL bypasses environment proxies. The deliberately different
	// port verifies that the dialer uses the configured backend port.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:0/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := io.Copy(io.Discard, resp.Body)
	if err := errors.Join(readErr, resp.Body.Close()); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Errorf("backend response status = %d, want %d", resp.StatusCode, http.StatusAccepted)
	}
}
