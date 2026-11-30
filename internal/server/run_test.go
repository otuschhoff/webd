package server

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"webd/internal/app"
)

const localTestTimeout = 5 * time.Second

func TestOpenEndpointsRollsBackOnBindFailure(t *testing.T) {
	t.Parallel()

	first := testListener(t)
	addr := first.Addr().String()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	busy := testListener(t)
	entries := []endpoint{
		{server: newInboundServer(addr, nil), scheme: "http"},
		{server: newInboundServer(busy.Addr().String(), nil), scheme: "https"},
	}
	listeners, err := openEndpoints(t.Context(), entries)
	if err == nil || listeners != nil || !strings.Contains(err.Error(), "listen https") {
		t.Fatalf("listeners=%v, error=%v; want second bind to fail", listeners, err)
	}
	var lc net.ListenConfig
	reopened, err := lc.Listen(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("first listener was not released: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
}

func TestServeEndpointsDrainsOrForcesActiveRequests(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		listener bool
		forced   bool
	}{
		{name: "cancellation drains requests"},
		{name: "listener failure drains peer", listener: true},
		{name: "drain deadline closes active request", forced: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			entered := make(chan struct{})
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(entered)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				w.WriteHeader(http.StatusNoContent)
			})
			first, peer := testListener(t), testListener(t)
			entries := []endpoint{
				{server: newInboundServer("", nil), scheme: "first"},
				{server: newInboundServer("", handler), scheme: "peer"},
			}
			grace := localTestTimeout
			if tc.forced {
				grace = 50 * time.Millisecond
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reloadCtx, stopReload := context.WithCancel(t.Context())
			defer stopReload()
			done := make(chan error, 1)
			go func() {
				done <- serveEndpoints(ctx, entries, []net.Listener{first, peer}, &tunnelSet{}, stopReload, grace, testLogger())
			}()
			conn := testDial(t, peer.Addr().String())
			writeLocalGET(t, conn)
			waitLocal(t, entered)
			if tc.listener {
				if err := first.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				cancel()
			}
			waitLocal(t, reloadCtx.Done())
			if !tc.forced {
				// Let the active request finish only after shutdown begins.
				// Use a send so cleanup remains the sole owner of close.
				select {
				case release <- struct{}{}:
				case <-time.After(localTestTimeout):
					t.Fatal("request did not remain active during drain")
				}
			}
			resp, readErr := http.ReadResponse(bufio.NewReader(conn), nil)
			if resp != nil {
				t.Cleanup(func() { _ = resp.Body.Close() })
			}
			var runErr error
			select {
			case runErr = <-done:
			case <-time.After(localTestTimeout):
				t.Fatal("listener supervisor did not return")
			}
			switch {
			case tc.forced:
				if !errors.Is(runErr, context.DeadlineExceeded) ||
					!errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
					t.Fatalf("forced shutdown: serve error=%v, read error=%v", runErr, readErr)
				}
			default:
				if readErr != nil || resp == nil || resp.StatusCode != http.StatusNoContent {
					t.Fatalf("drained response=%v, error=%v", resp, readErr)
				}
				if tc.listener && !errors.Is(runErr, net.ErrClosed) || !tc.listener && runErr != nil {
					t.Fatalf("supervisor error=%v, listener failure=%t", runErr, tc.listener)
				}
			}
		})
	}
}

func TestInboundHeaderAndIdleDeadlines(t *testing.T) {
	t.Parallel()

	srv := newInboundServer("", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	if srv.ReadHeaderTimeout != 10*time.Second || srv.IdleTimeout != 90*time.Second ||
		srv.ReadTimeout != 0 || srv.WriteTimeout != 0 {
		t.Fatalf("unexpected inbound timeouts: header=%v idle=%v read=%v write=%v",
			srv.ReadHeaderTimeout, srv.IdleTimeout, srv.ReadTimeout, srv.WriteTimeout)
	}
	srv.ReadHeaderTimeout = 100 * time.Millisecond
	srv.IdleTimeout = 100 * time.Millisecond
	ln := testListener(t)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve: %v", err)
		}
	})
	t.Run("stalled headers", func(t *testing.T) {
		conn := testDial(t, ln.Addr().String())
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n"); err != nil {
			t.Fatal(err)
		}
		var data [1]byte
		if _, err := conn.Read(data[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("read after header timeout = %v, want EOF", err)
		}
	})
	t.Run("unused keep-alive", func(t *testing.T) {
		conn := testDial(t, ln.Addr().String())
		writeLocalGET(t, conn)
		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil || resp.StatusCode != http.StatusNoContent {
			t.Fatalf("response status=%d, close=%v", resp.StatusCode, err)
		}
		if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
			t.Fatalf("read after idle timeout = %v, want EOF", err)
		}
	})
}

func TestReloadRoutesPublishesOnlyValidSnapshots(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "config.json")
	var active atomic.Pointer[routeSet]
	initial := newRouteSet(nil)
	active.Store(initial)
	for _, tc := range []struct {
		name, config string
		valid        bool
	}{
		{name: "invalid config", config: `{`},
		{name: "valid redirect", config: `{"routes":[{"path":"/old","redirect":"https://example.test/"}]}`, valid: true},
		{name: "failed reload retains redirect", config: `{`},
		{name: "duplicate redirect retains active routes", config: `{"routes":[
			{"path":"/old","redirect":"/one"},{"path":"/old/","redirect":"/two"}
		]}`},
		{name: "duplicate handler retains active routes", config: `{"routes":[
			{"path":"","handler":{"protocol":"file","path":"/one"}},
			{"path":"///","handler":{"protocol":"file","path":"/two"}}
		]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := active.Load()
			if err := os.WriteFile(configPath, []byte(tc.config), 0o600); err != nil {
				t.Fatal(err)
			}
			err := reloadRoutes(configPath, &active, testLogger())
			if tc.valid {
				if err != nil || before == active.Load() || len(active.Load().routes) != 1 {
					t.Fatalf("valid reload did not publish new routes: %v", err)
				}
			} else if err == nil || before != active.Load() {
				t.Fatalf("invalid reload changed active routes or hid error: %v", err)
			}
		})
	}
}

func TestReloadWorkerFinishesInFlightReloadOnCancellation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, []byte(`{"routes":[{"path":"/","redirect":"/new"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	certs, err := newCertReloader(filepath.Join(dir, "cert"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}

	var active atomic.Pointer[routeSet]
	oldTransport := &countIdleCloses{}
	proxy := &httputil.ReverseProxy{Transport: oldTransport}
	initial := newRouteSet([]routeProxy{{prefix: "/", proxy: proxy}})
	active.Store(initial)
	inFlight, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	logs := &app.LoggerSet{
		Ops: log.New(gatedLog{enter: sync.OnceFunc(func() { close(inFlight) }), release: release}, "", 0), Error: testLogger(),
	}
	signals := make(chan os.Signal, 2)
	signals <- syscall.SIGHUP
	signals <- syscall.SIGHUP
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runReloads(ctx, signals, configPath, &active, certs, logs)
	}()
	waitLocal(t, inFlight)
	published := active.Load()
	if published == initial || oldTransport.closes != 1 {
		t.Fatal("first reload did not publish and retire the old snapshot exactly once")
	}
	cancel()
	unblock()
	waitLocal(t, done)
	if active.Load() != published || oldTransport.closes != 1 {
		t.Fatal("a second route snapshot was published after cancellation")
	}
}

type gatedLog struct {
	enter   func()
	release <-chan struct{}
}

func (l gatedLog) Write(p []byte) (int, error) {
	l.enter()
	<-l.release
	return len(p), nil
}

type countIdleCloses struct{ closes int }

func (c *countIdleCloses) CloseIdleConnections() { c.closes++ }

func (*countIdleCloses) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("unexpected request to fixture transport")
}

func testListener(t *testing.T) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func testDial(t *testing.T, addr string) net.Conn {
	t.Helper()
	dialer := &net.Dialer{Timeout: localTestTimeout}
	conn, err := dialer.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(localTestTimeout)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func writeLocalGET(t *testing.T, conn net.Conn) {
	t.Helper()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
}

func waitLocal(t *testing.T, ready <-chan struct{}) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(localTestTimeout):
		t.Fatal("timed out waiting for local test peer")
	}
}

func testLogger() *log.Logger {
	return log.New(io.Discard, "", 0)
}

func testLocalProxy(t *testing.T, backendURL string) *httputil.ReverseProxy {
	t.Helper()
	u, err := url.Parse(backendURL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.Transport = testUpstreamTransport(t, backendURL)
	return proxy
}

func serveLocalHandler(t *testing.T, h http.Handler) net.Conn {
	t.Helper()
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	return testDial(t, server.Listener.Addr().String())
}
