package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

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
