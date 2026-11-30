package server

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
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
