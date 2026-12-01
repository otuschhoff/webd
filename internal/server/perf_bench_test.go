package server

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func BenchmarkRouteTrieMatch(b *testing.B) {
	routes := make([]routeProxy, 0, 200)
	for i := 0; i < 200; i++ {
		routes = append(routes, routeProxy{prefix: fmt.Sprintf("/api/v1/service/%d", i)})
	}
	matcher := buildRouteTrie(routes)
	path := "/api/v1/service/137/resource/abc"

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := matcher.match(path); got == nil {
			b.Fatal("expected route match")
		}
	}
}

func BenchmarkIsClientIPv4Allowed(b *testing.B) {
	ranges := make([]IPv4Range, 0, 2048)
	for i := 0; i < 2048; i++ {
		start := uint32(i * 128)
		ranges = append(ranges, IPv4Range{Start: start, End: start + 31})
	}
	normalized := normalizeIPv4Ranges(ranges)
	ip := "0.0.15.10"

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = isClientIPv4Allowed(ip, normalized)
	}
}

func BenchmarkNormalizeIPv4Ranges(b *testing.B) {
	input := make([]IPv4Range, 0, 4096)
	for i := 4095; i >= 0; i-- {
		start := uint32(i * 8)
		input = append(input, IPv4Range{Start: start, End: start + 4})
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = normalizeIPv4Ranges(input)
	}
}

func BenchmarkHandleProxyForwardedHeaders(b *testing.B) {
	b.Run("no_existing_forwarded", func(b *testing.B) {
		req := &http.Request{
			Header:     make(http.Header),
			Host:       "frontend.example.test:8443",
			RemoteAddr: "203.0.113.9:50123",
			TLS:        &tls.ConnectionState{},
		}

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req.Header.Del("Forwarded")
			handleProxyForwardedHeaders(req, "/apps/demo")
		}
	})

	b.Run("with_existing_forwarded", func(b *testing.B) {
		req := &http.Request{
			Header:     make(http.Header),
			Host:       "frontend.example.test",
			RemoteAddr: "203.0.113.9:50123",
		}
		req.Header.Set("Forwarded", `for=198.51.100.20;proto=http`)

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req.Header.Set("Forwarded", `for=198.51.100.20;proto=http`)
			handleProxyForwardedHeaders(req, "/apps/demo")
		}
	})
}

func BenchmarkConfigureRouteProxyRewrite(b *testing.B) {
	proxy := &httputil.ReverseProxy{}
	target := &url.URL{
		Scheme:   "http",
		Host:     "backend.internal:8080",
		Path:     "/base",
		RawPath:  "/base",
		RawQuery: "target=1",
	}
	configureRouteProxyRewrite(proxy, target, "/apps/demo", "")

	b.Run("no_existing_forwarded", func(b *testing.B) {
		req := &http.Request{
			Header:     make(http.Header),
			Host:       "frontend.example.test:8443",
			RemoteAddr: "203.0.113.9:50123",
			TLS:        &tls.ConnectionState{},
			URL: &url.URL{
				Path:     "/apps/demo/api/v1/items",
				RawPath:  "/apps/demo/api/v1/items",
				RawQuery: "request=1",
			},
		}

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req.URL.Path = "/apps/demo/api/v1/items"
			req.URL.RawPath = "/apps/demo/api/v1/items"
			req.URL.RawQuery = "request=1"
			req.Header.Del("Forwarded")
			proxy.Rewrite(&httputil.ProxyRequest{Out: req})
		}
	})

	b.Run("with_existing_forwarded", func(b *testing.B) {
		req := &http.Request{
			Header:     make(http.Header),
			Host:       "frontend.example.test",
			RemoteAddr: "203.0.113.9:50123",
			URL: &url.URL{
				Path:     "/apps/demo/api/v1/items",
				RawPath:  "/apps/demo/api/v1/items",
				RawQuery: "request=1",
			},
		}

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req.URL.Path = "/apps/demo/api/v1/items"
			req.URL.RawPath = "/apps/demo/api/v1/items"
			req.URL.RawQuery = "request=1"
			req.Header.Set("Forwarded", `for=198.51.100.20;proto=http`)
			proxy.Rewrite(&httputil.ProxyRequest{Out: req})
		}
	})

	b.Run("empty_rawpath", func(b *testing.B) {
		req := &http.Request{
			Header:     make(http.Header),
			Host:       "frontend.example.test",
			RemoteAddr: "203.0.113.9:50123",
			URL: &url.URL{
				Path:     "/apps/demo/api/v1/items",
				RawPath:  "",
				RawQuery: "request=1",
			},
		}

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req.URL.Path = "/apps/demo/api/v1/items"
			req.URL.RawPath = ""
			req.URL.RawQuery = "request=1"
			req.Header.Del("Forwarded")
			proxy.Rewrite(&httputil.ProxyRequest{Out: req})
		}
	})
}

func BenchmarkClientIP(b *testing.B) {
	b.Run("xff_single", func(b *testing.B) {
		req := &http.Request{Header: make(http.Header), RemoteAddr: "203.0.113.9:50123"}
		req.Header.Set("X-Forwarded-For", "198.51.100.7")
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = handleRequestRemoteIP(req)
		}
	})

	b.Run("xff_multi", func(b *testing.B) {
		req := &http.Request{Header: make(http.Header), RemoteAddr: "203.0.113.9:50123"}
		req.Header.Set("X-Forwarded-For", "198.51.100.7, 203.0.113.9")
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = handleRequestRemoteIP(req)
		}
	})

	b.Run("remote_addr", func(b *testing.B) {
		req := &http.Request{Header: make(http.Header), RemoteAddr: "203.0.113.9:50123"}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = handleRequestRemoteIP(req)
		}
	})
}

func BenchmarkBuildAccessLogLine(b *testing.B) {
	start := time.Date(2026, 4, 28, 12, 34, 56, 0, time.UTC)
	ip := "203.0.113.9"
	method := "GET"
	u := &url.URL{Path: "/apps/demo/api/v1/items", RawQuery: "foo=bar"}
	status := 200
	size := 12345
	durationMs := int64(17)
	userAgent := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"

	b.Run("builder", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = buildAccessLogLine(start, ip, method, accessLogURI(u), status, size, durationMs, userAgent)
		}
	})

	b.Run("sprintf_baseline", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = fmt.Sprintf(
				"t=%s i=%s x=%s u=%s c=%d b=%d d=%d a=%s",
				start.UTC().Format(time.RFC3339),
				ip,
				method,
				u.RequestURI(),
				status,
				size,
				durationMs,
				strconv.Quote(userAgent),
			)
		}
	})
}

type benchmarkResponseWriter struct {
	header http.Header
	status int
	size   int
}

func (w *benchmarkResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *benchmarkResponseWriter) WriteHeader(statusCode int) {
	w.status = statusCode
}

func (w *benchmarkResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.size += len(p)
	return len(p), nil
}

func BenchmarkAccessLogMiddleware(b *testing.B) {
	logger := log.New(io.Discard, "", 0)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	handler := accessLogMiddleware(next, logger, nil)
	req := &http.Request{
		Method:     http.MethodGet,
		Header:     make(http.Header),
		Host:       "frontend.example.test",
		RemoteAddr: "203.0.113.9:50123",
		URL: &url.URL{
			Path:     "/apps/demo/api/v1/items",
			RawQuery: "foo=bar",
		},
	}
	req.Header.Set("User-Agent", "bench-agent/1.0")
	w := &benchmarkResponseWriter{}

	b.Run("current_middleware", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			w.status = 0
			w.size = 0
			handler.ServeHTTP(w, req)
		}
	})

	b.Run("manual_inline_baseline", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			w.status = 0
			w.size = 0
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w}
			next.ServeHTTP(rec, req)
			if rec.status == 0 {
				rec.status = http.StatusOK
			}
			logger.Print(buildAccessLogLine(
				start,
				handleRequestRemoteIP(req),
				req.Method,
				accessLogURI(req.URL),
				rec.status,
				rec.size,
				time.Since(start).Milliseconds(),
				req.UserAgent(),
			))
		}
	})
}
