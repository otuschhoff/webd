package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func BenchmarkProxyBufferRoundTrip(b *testing.B) {
	var pool byteSlicePool
	pool.Put(pool.Get())
	b.ReportAllocs()
	for b.Loop() {
		pool.Put(pool.Get())
	}
}

func BenchmarkProxyResponse(b *testing.B) {
	for _, tt := range []struct {
		name                string
		size                int
		rewrite, unknownLen bool
	}{
		{name: "copy", size: 64 << 10},
		{name: "copy_2MiB", size: 2 << 20},
		{name: "tiny_html", size: 256, rewrite: true},
		{name: "small_html", size: 4 << 10, rewrite: true},
		{name: "small_html_unknown", size: 4 << 10, rewrite: true, unknownLen: true},
		{name: "medium_html_unknown", size: 600 << 10, rewrite: true, unknownLen: true},
		{name: "html_at_limit", size: maxHTMLRewriteBytes, rewrite: true},
		{name: "html_at_limit_unknown", size: maxHTMLRewriteBytes, rewrite: true, unknownLen: true},
		{name: "large_html_known", size: 2 * maxHTMLRewriteBytes, rewrite: true},
		{name: "large_html_unknown", size: 2 * maxHTMLRewriteBytes, rewrite: true, unknownLen: true},
	} {
		b.Run(tt.name, func(b *testing.B) {
			const start, end = "<html><head></head><body>", "</body></html>"
			body := start + strings.Repeat("x", tt.size-len(start)-len(end)) + end
			proxy := benchmarkProxy(b, body, tt.rewrite, tt.unknownLen)
			req := httptest.NewRequest(http.MethodGet, "https://frontend.example/app/", nil)
			check := httptest.NewRecorder()
			proxy.ServeHTTP(check, req)
			want := body
			if tt.rewrite && tt.size <= maxHTMLRewriteBytes {
				want = strings.Replace(body, "<head>", `<head><base href="/app/">`, 1)
			}
			if check.Code != http.StatusOK || check.Body.String() != want {
				b.Fatalf("unexpected proxy response: status %d, body size %d, want %d", check.Code, check.Body.Len(), len(want))
			}
			w := &heapBenchmarkWriter{header: make(http.Header)}
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				w.reset()
				proxy.ServeHTTP(w, req)
				if w.status != http.StatusOK {
					b.Fatalf("proxy returned %d", w.status)
				}
			}
		})
	}
}

func BenchmarkConcurrentOversizedHTML(b *testing.B) {
	body := strings.Repeat("x", 2*maxHTMLRewriteBytes)
	proxy := benchmarkProxy(b, body, true, true)
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		req := httptest.NewRequest(http.MethodGet, "https://frontend.example/app/", nil)
		w := &heapBenchmarkWriter{header: make(http.Header)}
		for pb.Next() {
			w.reset()
			proxy.ServeHTTP(w, req)
			if w.status != http.StatusOK {
				b.Errorf("proxy returned %d", w.status)
				return
			}
		}
	})
}

func benchmarkProxy(b *testing.B, body string, rewrite, unknownLen bool) http.Handler {
	b.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if unknownLen {
			if err := http.NewResponseController(w).Flush(); err != nil {
				b.Error(err)
				return
			}
		} else {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
		if _, err := io.WriteString(w, body); err != nil {
			b.Error(err)
		}
	}))
	b.Cleanup(upstream.Close)
	target, err := url.Parse(upstream.URL)
	if err != nil {
		b.Fatal(err)
	}
	port, err := strconv.Atoi(target.Port())
	if err != nil {
		b.Fatal(err)
	}
	routes, err := buildRouteProxies(&Config{Routes: []Route{{
		Path: "/app", RewriteBaseHref: &rewrite,
		Handler: &Handler{
			Protocol: "http", Hostname: target.Hostname(), Port: port, Path: "/",
			IPv4Addresses: []string{target.Hostname()},
		},
	}}}, testLogger())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { closeRouteProxies(routes) })
	routes[0].proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		b.Error(err)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	}
	return accessLogMiddleware(routes[0].proxy, testLogger(), nil)
}

type heapBenchmarkWriter struct {
	header http.Header
	status int
}

func (w *heapBenchmarkWriter) reset() {
	clear(w.header)
	w.status = 0
}

func (w *heapBenchmarkWriter) Header() http.Header    { return w.header }
func (w *heapBenchmarkWriter) WriteHeader(status int) { w.status = status }
func (w *heapBenchmarkWriter) Write(p []byte) (int, error) {
	w.Flush()
	return len(p), nil
}

func (w *heapBenchmarkWriter) Flush() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
}

func BenchmarkLoadRuntimeJSON(b *testing.B) {
	for _, size := range []int{32, 512} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			cfg := Config{Routes: make([]Route, size)}
			for i := range cfg.Routes {
				cfg.Routes[i] = Route{Path: fmt.Sprintf("/app-%04d", i), Handler: &Handler{
					Protocol: "http", Hostname: "backend.example", Port: 8080, Path: "/base",
					IPv4Addresses: []string{"192.0.2.1"},
				}}
			}
			body, err := json.Marshal(cfg)
			if err != nil {
				b.Fatal(err)
			}
			path := filepath.Join(b.TempDir(), "runtime.json")
			if err := os.WriteFile(path, body, 0o600); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := LoadJSON(path); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkRouteTrieBuild(b *testing.B) {
	routes := make([]routeProxy, 512)
	for i := range routes {
		routes[i].prefix = fmt.Sprintf("/app-%04d", i)
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = buildRouteTrie(routes)
	}
}

func BenchmarkDirectoryListing(b *testing.B) {
	dir := b.TempDir()
	for i := range 256 {
		path := filepath.Join(dir, fmt.Sprintf("Example-%03d.txt", i))
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			b.Fatal(err)
		}
	}
	handler, err := newLocalFileHandler("/", dir, true)
	if err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := &heapBenchmarkWriter{header: make(http.Header)}
	b.ReportAllocs()
	for b.Loop() {
		w.reset()
		handler.ServeHTTP(w, req)
		if w.status != http.StatusOK {
			b.Fatalf("directory handler returned %d", w.status)
		}
	}
}
