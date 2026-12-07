package server

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/syslog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func BenchmarkRejectedRequest(b *testing.B) {
	benchmarkRejectedRequest(b, log.New(countingLogSink{}, "", 0), false)
}

func BenchmarkRejectedRequestParallel(b *testing.B) {
	benchmarkRejectedRequest(b, log.New(countingLogSink{}, "", 0), true)
}

func BenchmarkRejectedRequestSyslog(b *testing.B) {
	path := filepath.Join(b.TempDir(), "log")
	sink, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		b.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var buf [8192]byte
		for {
			if _, readErr := sink.Read(buf[:]); readErr != nil {
				if !errors.Is(readErr, net.ErrClosed) {
					b.Error(readErr)
				}
				return
			}
		}
	}()
	b.Cleanup(func() {
		if closeErr := sink.Close(); closeErr != nil {
			b.Error(closeErr)
		}
		<-done
	})
	writer, err := syslog.Dial("unixgram", path, syslog.LOG_DAEMON|syslog.LOG_INFO, "webd-bench")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if closeErr := writer.Close(); closeErr != nil {
			b.Error(closeErr)
		}
	})
	benchmarkRejectedRequest(b, log.New(writer, "", 0), false)
}

func benchmarkRejectedRequest(b *testing.B, logger *log.Logger, parallel bool) {
	b.Helper()
	var active atomic.Pointer[routeSet]
	active.Store(newRouteSet([]routeProxy{{
		prefix: "/private", allowedIPv4Ranges: []IPv4Range{{Start: 1, End: 1}},
	}}))
	handler := accessLogMiddleware(newRequestRouter(&active, logger, ":443", nil), logger, nil)
	for _, tt := range []struct {
		name, path string
		status     int
	}{
		{name: "not_found", path: "/missing?from=test", status: http.StatusNotFound},
		{name: "forbidden", path: "/private?from=test", status: http.StatusForbidden},
	} {
		b.Run(tt.name, func(b *testing.B) {
			req := httptest.NewRequest(http.MethodGet, "https://frontend.example"+tt.path, nil)
			req.Header.Set("User-Agent", "benchmark-agent")
			b.ReportAllocs()
			if parallel {
				b.RunParallel(func(pb *testing.PB) {
					w := &heapBenchmarkWriter{header: make(http.Header)}
					for pb.Next() {
						w.reset()
						handler.ServeHTTP(w, req)
						if w.status != tt.status {
							b.Errorf("status = %d, want %d", w.status, tt.status)
							return
						}
					}
				})
				return
			}
			w := &heapBenchmarkWriter{header: make(http.Header)}
			for b.Loop() {
				w.reset()
				handler.ServeHTTP(w, req)
				if w.status != tt.status {
					b.Fatalf("status = %d, want %d", w.status, tt.status)
				}
			}
		})
	}
}

func BenchmarkAccessLogAgent(b *testing.B) {
	for _, tt := range []struct{ name, agent string }{
		{name: "ordinary", agent: "benchmark-agent"},
		{name: "long_ascii", agent: strings.Repeat("x", 1024)},
		{name: "long_escaped", agent: strings.Repeat("\"\\\xff", 342)},
	} {
		b.Run(tt.name, func(b *testing.B) {
			start := time.Date(2026, 4, 28, 12, 34, 56, 0, time.UTC)
			uri := logURI{path: "/missing", query: "from=test", hasQuery: true}
			b.ReportAllocs()
			for b.Loop() {
				_ = buildAccessLogLine(start, "203.0.113.9", "GET", uri, 404, 19, 0, tt.agent)
			}
		})
	}
}

// Unlike io.Discard, this writer does not trigger log.Logger's early exit.
type countingLogSink struct{}

func (countingLogSink) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkLoggedProxy(b *testing.B) {
	for _, tt := range []struct {
		name        string
		size        int
		reuseParsed bool
	}{
		{name: "small_response"},
		{name: "warm_parsed_get", reuseParsed: true},
		{name: "256KiB", size: 256 << 10},
		{name: "8MiB", size: 8 << 20},
	} {
		b.Run(tt.name, func(b *testing.B) {
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.size == 0 {
					if _, err := io.WriteString(w, strings.Repeat("x", 512)); err != nil {
						b.Error(err)
					}
					return
				}
				n, err := io.Copy(io.Discard, r.Body)
				if err != nil || n != int64(tt.size) {
					b.Errorf("upstream read %d bytes: %v", n, err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			var upstreamConnections atomic.Int64
			if tt.reuseParsed {
				upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
					if state == http.StateNew {
						upstreamConnections.Add(1)
					}
				}
			}
			upstream.Start()
			b.Cleanup(upstream.Close)
			addr, ok := upstream.Listener.Addr().(*net.TCPAddr)
			if !ok {
				b.Fatal("upstream is not TCP")
			}
			ip := addr.IP.String()
			logger := log.New(countingLogSink{}, "", 0)
			routes, err := buildRouteProxies(&Config{Routes: []Route{{
				Path: "/app", Handler: &Handler{
					Protocol: "http", Hostname: ip, Port: addr.Port, IPv4Addresses: []string{ip},
				},
			}}}, logger)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { closeRouteProxies(routes) })
			var active atomic.Pointer[routeSet]
			active.Store(newRouteSet(routes))
			proxy := accessLogMiddleware(newRequestRouter(&active, logger, ":443", nil), logger, nil)
			data := strings.Repeat("x", tt.size)
			w := &benchmarkResponseWriter{header: make(http.Header)}
			wantStatus, wantSize := http.StatusNoContent, 0
			method, transferSize := http.MethodPost, tt.size
			if tt.size == 0 {
				method, transferSize = http.MethodGet, 512
				wantStatus, wantSize = http.StatusOK, 512
			}
			const target = "https://frontend.example/app/resource?from=test"
			var parsed *http.Request
			if tt.reuseParsed {
				// The production proxy clones the request before rewriting it.
				parsed = httptest.NewRequest(http.MethodGet, target, nil)
				proxy.ServeHTTP(w, parsed)
				if w.status != wantStatus || w.size != wantSize {
					b.Fatalf("warm-up status=%d size=%d", w.status, w.size)
				}
			}
			b.SetBytes(int64(transferSize))
			b.ReportAllocs()
			for b.Loop() {
				clear(w.header)
				w.status, w.size = 0, 0
				req := parsed
				if req == nil {
					req = httptest.NewRequest(method, target, strings.NewReader(data))
				}
				proxy.ServeHTTP(w, req)
				if w.status != wantStatus || w.size != wantSize {
					b.Fatalf("proxy status=%d size=%d", w.status, w.size)
				}
			}
			if tt.reuseParsed && upstreamConnections.Load() != 1 {
				b.Fatalf("upstream accepted %d connections, want one", upstreamConnections.Load())
			}
		})
	}
}

// Run with -benchtime=1x. The live heap delta includes both loopback peers.
func BenchmarkIdleWebSockets(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := exchangeWebSocketFrame(w); err != nil {
			b.Error(err)
		}
	}))
	b.Cleanup(upstream.Close)
	benchmarkIdleWebSockets(b, upstream, false)
}

// Run with -benchtime=1x. One batch runs while the WebSockets remain parked.
func BenchmarkMixedProxy(b *testing.B) {
	var accepted atomic.Uint64
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case isWebSocketUpgrade(r):
			if err := exchangeWebSocketFrame(w); err != nil {
				b.Error(err)
			}
		case r.Method == http.MethodPost:
			if n, err := io.Copy(io.Discard, r.Body); err != nil || n != 8<<20 {
				b.Errorf("upstream read %d bytes: %v", n, err)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			if _, err := io.WriteString(w, strings.Repeat("x", 512)); err != nil {
				b.Error(err)
			}
		}
	}))
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			accepted.Add(1)
		}
	}
	upstream.Start()
	b.Cleanup(upstream.Close)
	benchmarkIdleWebSockets(b, upstream, true)
	b.ReportMetric(float64(accepted.Load())/float64(b.N), "upstream-conns/batch")
}

// BenchmarkActiveTunnel times exchanges over a real upgrade. The proxy treats
// the upgraded byte stream as opaque, so the echo fixture need not parse frames.
func BenchmarkActiveTunnel(b *testing.B) {
	for _, size := range []int{64, 256 << 10} {
		name := "small"
		if size > 64 {
			name = "bulk"
		}
		b.Run(name, func(b *testing.B) { benchmarkActiveTunnel(b, size) })
	}
}

func benchmarkActiveTunnel(b *testing.B, size int) {
	b.Helper()
	done := make(chan error, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		if _, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
			done <- err
			return
		}
		if err = rw.Flush(); err != nil {
			done <- err
			return
		}
		data := make([]byte, size)
		for {
			if _, err = io.ReadFull(rw, data); err != nil {
				if errors.Is(err, io.EOF) {
					err = nil
				}
				done <- err
				return
			}
			if _, err = conn.Write(data); err != nil {
				done <- err
				return
			}
		}
	}))
	b.Cleanup(upstream.Close)
	benchmarkTunnelExchange(b, upstream, size)
	select {
	case err := <-done:
		if err != nil {
			b.Fatal(err)
		}
	case <-time.After(localTestTimeout):
		b.Fatal("upstream did not finish")
	}
}

func benchmarkTunnelExchange(b *testing.B, upstream *httptest.Server, size int) {
	b.Helper()
	addr, ok := upstream.Listener.Addr().(*net.TCPAddr)
	if !ok {
		b.Fatal("upstream is not TCP")
	}
	ip := addr.IP.String()
	handler := &Handler{Protocol: "http", Hostname: ip, Port: addr.Port, IPv4Addresses: []string{ip}}
	logger := log.New(countingLogSink{}, "", 0)
	routes, err := buildRouteProxies(&Config{Routes: []Route{{
		Path: "/", Handler: handler, WebsocketHandler: handler,
	}}}, logger)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { closeRouteProxies(routes) })
	front := httptest.NewTLSServer(accessLogMiddleware(routes[0].websocketProxy, logger, &tunnelSet{}))
	b.Cleanup(front.Close)
	transport, ok := front.Client().Transport.(*http.Transport)
	if !ok {
		b.Fatal("frontend client is not using an HTTP transport")
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: localTestTimeout},
		"tcp", front.Listener.Addr().String(), transport.TLSClientConfig)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err = io.WriteString(conn, websocketRequest); err != nil {
		b.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		b.Fatal(err)
	}
	if err = resp.Body.Close(); err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		b.Fatalf("upgrade status=%d, close=%v", resp.StatusCode, err)
	}
	payload := []byte(strings.Repeat("x", size))
	echo := make([]byte, size)
	b.SetBytes(int64(size) * 2)
	b.ReportAllocs()
	for b.Loop() {
		if _, err = conn.Write(payload); err != nil {
			b.Fatal(err)
		}
		if _, err = io.ReadFull(reader, echo); err != nil {
			b.Fatal(err)
		}
	}
	if string(echo) != string(payload) {
		b.Fatal("echo differs from payload")
	}
}

func benchmarkIdleWebSockets(b *testing.B, upstream *httptest.Server, mixed bool) {
	b.Helper()
	const tunnels = 64
	addr, ok := upstream.Listener.Addr().(*net.TCPAddr)
	if !ok {
		b.Fatal("upstream is not TCP")
	}
	ip := addr.IP.String()
	handler := &Handler{Protocol: "http", Hostname: ip, Port: addr.Port, IPv4Addresses: []string{ip}}
	logger := log.New(countingLogSink{}, "", 0)
	cfg := &Config{Routes: []Route{{Path: "/", Handler: handler, WebsocketHandler: handler}}}
	var reloadPath string
	if mixed {
		cfg.Routes[0].Path = "/app"
		cfg.Routes = append(cfg.Routes,
			Route{Path: "/alias", Handler: handler},
			Route{Path: "/private", Handler: handler, AllowedIPv4Ranges: []IPv4Range{{Start: 1, End: 1}}},
		)
		reloadPath = filepath.Join(b.TempDir(), "runtime.json")
		data, err := json.Marshal(cfg)
		if err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(reloadPath, data, 0o600); err != nil {
			b.Fatal(err)
		}
	}
	routes, err := buildRouteProxies(cfg, logger)
	if err != nil {
		b.Fatal(err)
	}
	var active atomic.Pointer[routeSet]
	active.Store(newRouteSet(routes))
	b.Cleanup(func() { closeRouteProxies(active.Load().routes) })
	tracked := &tunnelSet{}
	front := httptest.NewTLSServer(accessLogMiddleware(newRequestRouter(&active, logger, ":443", nil), logger, tracked))
	b.Cleanup(front.Close)
	transport, ok := front.Client().Transport.(*http.Transport)
	if !ok {
		b.Fatal("frontend client is not using an HTTP transport")
	}
	for b.Loop() {
		var before, during runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		var clients [tunnels]struct {
			conn   net.Conn
			reader *bufio.Reader
		}
		for i := range clients {
			conn, dialErr := tls.DialWithDialer(&net.Dialer{Timeout: localTestTimeout},
				"tcp", front.Listener.Addr().String(), transport.TLSClientConfig)
			if dialErr != nil {
				b.Fatal(dialErr)
			}
			b.Cleanup(func() { _ = conn.Close() })
			if err := conn.SetDeadline(time.Now().Add(localTestTimeout)); err != nil {
				b.Fatal(err)
			}
			request := websocketRequest
			if mixed {
				request = strings.Replace(request, "GET / ", "GET /app ", 1)
			}
			if _, err := io.WriteString(conn, request); err != nil {
				b.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, nil)
			if err != nil {
				b.Fatal(err)
			}
			if err := resp.Body.Close(); err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
				b.Fatalf("upgrade status=%d, close=%v", resp.StatusCode, err)
			}
			clients[i].conn, clients[i].reader = conn, reader
		}
		// Allow both proxy copy goroutines to enter their blocking reads.
		time.Sleep(50 * time.Millisecond)
		runtime.GC()
		runtime.ReadMemStats(&during)
		if mixed {
			benchmarkMixedRequests(b, front)
			if err := reloadRoutes(reloadPath, &active, logger); err != nil {
				b.Fatal(err)
			}
			benchmarkProxyRequest(b, front, http.MethodGet, "/app/item", "", http.StatusOK)
		}
		for _, client := range clients {
			if _, err := client.conn.Write([]byte{0x81, 0x81, 1, 2, 3, 4, 'x' ^ 1}); err != nil {
				b.Fatal(err)
			}
			var echo [3]byte
			if _, err := io.ReadFull(client.reader, echo[:]); err != nil || echo != [3]byte{0x81, 1, 'x'} {
				b.Fatalf("echo after idle = %v, %v", echo, err)
			}
			if err := client.conn.Close(); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric((float64(during.HeapAlloc)-float64(before.HeapAlloc))/tunnels, "live-B/tunnel")
	}
}

func benchmarkMixedRequests(b *testing.B, front *httptest.Server) {
	b.Helper()
	payload := strings.Repeat("x", 8<<20)
	start := time.Now()
	for i := range 100 {
		path, status := "/missing?q=1", http.StatusNotFound
		method, body := http.MethodGet, ""
		switch {
		case i == 50:
			path, status = "/app/upload", http.StatusNoContent
			method, body = http.MethodPost, payload
		case i%20 == 0:
			path, status = "/alias/item", http.StatusOK
		case i%5 == 0:
			path, status = "/private?q=1", http.StatusForbidden
		}
		benchmarkProxyRequest(b, front, method, path, body, status)
	}
	b.ReportMetric(float64(time.Since(start).Nanoseconds()), "mixed-ns/batch")
}

func benchmarkProxyRequest(b *testing.B, front *httptest.Server, method, path, body string, status int) {
	b.Helper()
	req, err := http.NewRequestWithContext(b.Context(), method, front.URL+path, strings.NewReader(body))
	if err != nil {
		b.Fatal(err)
	}
	resp, err := front.Client().Do(req)
	if err != nil {
		b.Fatal(err)
	}
	n, readErr := io.Copy(io.Discard, resp.Body)
	closeErr := resp.Body.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		b.Fatal(err)
	}
	if resp.StatusCode != status || (status == http.StatusOK && n != 512) {
		b.Fatalf("%s %s: got status=%d body=%d, want status=%d", method, path, resp.StatusCode, n, status)
	}
}
