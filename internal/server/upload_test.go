package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProxyStreamsUpload(t *testing.T) {
	t.Parallel()
	const first = "first chunk"
	tail := strings.Repeat("abcdef01", 1<<17)
	for _, cancelUpload := range []bool{false, true} {
		name := "complete"
		if cancelUpload {
			name = "cancel"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), localTestTimeout)
			defer cancel()
			firstReceived := make(chan struct{})
			upstreamDone := make(chan error, 1)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var prefix [len(first)]byte
				if _, err := io.ReadFull(r.Body, prefix[:]); err != nil || string(prefix[:]) != first {
					t.Errorf("first upload chunk = %q, err=%v", prefix, err)
					return
				}
				close(firstReceived)
				if cancelUpload {
					_, err := io.Copy(io.Discard, r.Body)
					upstreamDone <- err
					return
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != tail {
					t.Errorf("upload tail: got %d bytes, err=%v", len(body), err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer upstream.Close()
			addr, ok := upstream.Listener.Addr().(*net.TCPAddr)
			if !ok {
				t.Fatal("upstream is not TCP")
			}
			ip := addr.IP.String()
			logger := testLogger()
			routes, err := buildRouteProxies(&Config{Routes: []Route{{
				Path: "/", Handler: &Handler{Protocol: "http", Hostname: ip, Port: addr.Port, IPv4Addresses: []string{ip}},
			}}}, logger)
			if err != nil {
				t.Fatal(err)
			}
			defer closeRouteProxies(routes)
			front := httptest.NewServer(accessLogMiddleware(routes[0].proxy, logger, nil))
			defer front.Close()
			reader, writer := io.Pipe()
			defer func() { _ = writer.Close() }()
			stop := context.AfterFunc(ctx, func() { _ = writer.CloseWithError(ctx.Err()) })
			defer stop()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, front.URL, reader)
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				resp, err := front.Client().Do(req)
				if err == nil {
					if resp.StatusCode != http.StatusNoContent {
						t.Errorf("upload status = %d", resp.StatusCode)
					}
					err = resp.Body.Close()
				}
				result <- err
			}()
			if _, err := io.WriteString(writer, first); err != nil {
				t.Fatal(err)
			}
			select {
			case <-firstReceived:
			case <-ctx.Done():
				t.Fatal("upstream did not receive data before client finished")
			}
			if cancelUpload {
				cancel()
				if err := <-result; !errors.Is(err, context.Canceled) {
					t.Fatalf("client cancellation error = %v", err)
				}
				select {
				case err := <-upstreamDone:
					if err == nil {
						t.Fatal("upstream saw a complete rather than a canceled upload")
					}
				case <-time.After(localTestTimeout):
					t.Fatal("upstream upload did not terminate on cancellation")
				}
				return
			}
			if _, err := io.WriteString(writer, tail); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		})
	}
}
