package server

import (
	"bufio"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func BenchmarkRejectedRequest(b *testing.B) {
	var active atomic.Pointer[routeSet]
	active.Store(newRouteSet([]routeProxy{{
		prefix: "/private", allowedIPv4Ranges: []IPv4Range{{Start: 1, End: 1}},
	}}))
	logger := log.New(countingLogSink{}, "", 0)
	handler := accessLogMiddleware(newRequestRouter(&active, logger, ":443"), logger, nil)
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
			w := &heapBenchmarkWriter{header: make(http.Header)}
			b.ReportAllocs()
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

// Unlike io.Discard, this writer does not trigger log.Logger's early exit.
type countingLogSink struct{}

func (countingLogSink) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkLoggedProxy(b *testing.B) {
	for _, tt := range []struct {
		name string
		size int
	}{
		{name: "small_response"},
		{name: "256KiB", size: 256 << 10},
		{name: "8MiB", size: 8 << 20},
	} {
		b.Run(tt.name, func(b *testing.B) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			proxy := accessLogMiddleware(newRequestRouter(&active, logger, ":443"), logger, nil)
			data := strings.Repeat("x", tt.size)
			w := &benchmarkResponseWriter{header: make(http.Header)}
			wantStatus, wantSize := http.StatusNoContent, 0
			method, transferSize := http.MethodPost, tt.size
			if tt.size == 0 {
				method, transferSize = http.MethodGet, 512
				wantStatus, wantSize = http.StatusOK, 512
			}
			b.SetBytes(int64(transferSize))
			b.ReportAllocs()
			for b.Loop() {
				clear(w.header)
				w.status, w.size = 0, 0
				req := httptest.NewRequest(method, "https://frontend.example/app/resource?from=test", strings.NewReader(data))
				proxy.ServeHTTP(w, req)
				if w.status != wantStatus || w.size != wantSize {
					b.Fatalf("proxy status=%d size=%d", w.status, w.size)
				}
			}
		})
	}
}

// Run with -benchtime=1x. The live heap delta includes both loopback peers.
func BenchmarkIdleWebSockets(b *testing.B) {
	const tunnels = 64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := exchangeWebSocketFrame(w); err != nil {
			b.Error(err)
		}
	}))
	b.Cleanup(upstream.Close)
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
	var active atomic.Pointer[routeSet]
	active.Store(newRouteSet(routes))
	tracked := &tunnelSet{}
	front := httptest.NewTLSServer(accessLogMiddleware(newRequestRouter(&active, logger, ":443"), logger, tracked))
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
			if _, err := io.WriteString(conn, websocketRequest); err != nil {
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
