package server

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"testing"
)

func TestHandleProxyForwardedHeaders_SetsCommonForwardedHeaders(t *testing.T) {
	req := &http.Request{
		Header:     make(http.Header),
		Host:       "frontend.example.test:8443",
		RemoteAddr: "203.0.113.9:50123",
		TLS:        &tls.ConnectionState{},
	}

	handleProxyForwardedHeaders(req, "/apps/demo")

	if got := req.Header.Get("X-Real-IP"); got != "203.0.113.9" {
		t.Fatalf("X-Real-IP = %q, want %q", got, "203.0.113.9")
	}
	if got := req.Header.Get("X-Forwarded-Host"); got != "frontend.example.test:8443" {
		t.Fatalf("X-Forwarded-Host = %q, want %q", got, "frontend.example.test:8443")
	}
	if got := req.Header.Get("X-Forwarded-Proto"); got != "https" {
		t.Fatalf("X-Forwarded-Proto = %q, want %q", got, "https")
	}
	if got := req.Header.Get("X-Forwarded-Port"); got != "8443" {
		t.Fatalf("X-Forwarded-Port = %q, want %q", got, "8443")
	}
	if got := req.Header.Get("X-Forwarded-Prefix"); got != "/apps/demo" {
		t.Fatalf("X-Forwarded-Prefix = %q, want %q", got, "/apps/demo")
	}
	if got := req.Header.Get("Forwarded"); got != `for="203.0.113.9";host="frontend.example.test:8443";proto=https` {
		t.Fatalf("Forwarded = %q, want expected RFC7239 value", got)
	}
}

func TestHandleProxyForwardedHeaders_OmitsPrefixForRootRoute(t *testing.T) {
	req := &http.Request{
		Header:     make(http.Header),
		Host:       "frontend.example.test",
		RemoteAddr: "203.0.113.9:50123",
	}
	req.Header.Set("X-Forwarded-Prefix", "/stale")

	handleProxyForwardedHeaders(req, "")

	if got := req.Header.Values("X-Forwarded-Prefix"); len(got) != 0 {
		t.Fatalf("X-Forwarded-Prefix = %q, want absent for root route", got)
	}
}

func TestHandleProxyForwardedHeaders_ReplacesForwardedHeader(t *testing.T) {
	req := &http.Request{
		Header:     make(http.Header),
		Host:       "frontend.example.test",
		RemoteAddr: "203.0.113.9:50123",
	}
	req.Header.Set("Forwarded", `for=198.51.100.20;proto=http`)
	req.Trailer = http.Header{"x-forwarded-for": {"198.51.100.20"}, "Checksum": {"ok"}}

	handleProxyForwardedHeaders(req, "/apps/demo")

	if got := req.Header.Get("Forwarded"); got != `for="203.0.113.9";host="frontend.example.test";proto=http` {
		t.Fatalf("Forwarded = %q, want only the peer value", got)
	}
	if len(req.Trailer) != 1 || req.Trailer.Get("Checksum") != "ok" {
		t.Fatalf("unexpected forwarding trailer filter result: %v", req.Trailer)
	}
}

func TestHandleProxyForwardedHeaders_ValuesDoNotOverlap(t *testing.T) {
	t.Parallel()

	req := &http.Request{
		Header:     make(http.Header),
		Host:       `a"b\c.example`,
		RemoteAddr: "192.0.2.3:1234",
	}
	req.Header.Add("X-Real-IP", "stale")
	req.Header.Add("X-Real-IP", "also stale")
	handleProxyForwardedHeaders(req, "/items")
	if got := req.Header.Values("X-Real-IP"); len(got) != 1 || got[0] != "192.0.2.3" {
		t.Fatalf("X-Real-IP = %q, want one replacement value", got)
	}
	req.Header.Add("X-Real-IP", "192.0.2.4")
	if got := req.Header.Get("X-Forwarded-Host"); got != req.Host {
		t.Fatalf("appending X-Real-IP changed X-Forwarded-Host to %q", got)
	}
	if got := req.Header.Get("Forwarded"); got != `for="192.0.2.3";host="a\"b\\c.example";proto=http` {
		t.Fatalf("Forwarded = %q, want escaped host", got)
	}
}

func TestConfigureRouteProxyRewrite_SetsForwardedPrefix(t *testing.T) {
	proxy := &httputil.ReverseProxy{}
	target := &url.URL{Scheme: "http", Host: "backend.internal:8080", Path: "/base"}
	configureRouteProxyRewrite(proxy, target, "/apps/demo", "")

	req := &http.Request{
		Header:     make(http.Header),
		Host:       "frontend.example.test",
		RemoteAddr: "203.0.113.9:50123",
		URL: &url.URL{
			Path:    "/apps/demo/api/v1/items",
			RawPath: "/apps/demo/api/v1/items",
		},
	}

	proxy.Rewrite(&httputil.ProxyRequest{Out: req})

	if got := req.URL.Scheme; got != "http" {
		t.Fatalf("req.URL.Scheme = %q, want %q", got, "http")
	}
	if got := req.URL.Host; got != "backend.internal:8080" {
		t.Fatalf("req.URL.Host = %q, want %q", got, "backend.internal:8080")
	}
	if got := req.URL.Path; got != "/base/api/v1/items" {
		t.Fatalf("req.URL.Path = %q, want %q", got, "/base/api/v1/items")
	}
	if got := req.Header.Get("X-Forwarded-Prefix"); got != "/apps/demo" {
		t.Fatalf("X-Forwarded-Prefix = %q, want %q", got, "/apps/demo")
	}
}

func TestProxySendsPeerForwardingHeaders(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for key, want := range map[string]string{
			"X-Forwarded-For":    "2001:db8::1",
			"X-Real-IP":          "2001:db8::1",
			"X-Forwarded-Host":   "frontend.example:8443",
			"X-Forwarded-Proto":  "https",
			"X-Forwarded-Port":   "8443",
			"X-Forwarded-Prefix": "/app",
			"Forwarded":          `for="[2001:db8::1]";host="frontend.example:8443";proto=https`,
			"X-Forwarded-Server": "",
		} {
			got := r.Header.Values(key)
			if (want == "" && len(got) != 0) || (want != "" && !slices.Equal(got, []string{want})) {
				t.Errorf("upstream %s = %q, want %q", key, got, want)
			}
		}
		if r.Host != "backend.example" || r.URL.RequestURI() != "/base/item%20name?target=1&request=2" {
			t.Errorf("upstream Host = %q, URI = %q", r.Host, r.URL.RequestURI())
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(upstream.Close)
	target, err := url.Parse(upstream.URL + "/base?target=1")
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(target.Port())
	if err != nil {
		t.Fatal(err)
	}
	routes, err := buildRouteProxies(&Config{Routes: []Route{{
		Path: "/app", RewriteHost: "backend.example",
		Handler: &Handler{
			Protocol: target.Scheme, Hostname: target.Hostname(), Port: port, Path: target.Path,
			RawQuery: target.RawQuery, IPv4Addresses: []string{target.Hostname()},
		},
	}}}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeRouteProxies(routes) })
	req := httptest.NewRequest(http.MethodGet, "https://frontend.example:8443/app/item%20name?request=2&invalid=%zz", nil)
	req.RemoteAddr = "[2001:db8::1]:1234"
	req.Header.Set("X-Forwarded-For", "192.0.2.44")
	req.Header.Set("X-Forwarded-Server", "previous.example")
	req.Header.Set("Forwarded", "for=192.0.2.44")
	rec := httptest.NewRecorder()
	routes[0].proxy.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("proxy returned %d, want 204", rec.Code)
	}
	if req.Header.Get("Forwarded") != "for=192.0.2.44" {
		t.Fatal("proxy modified inbound headers")
	}
}
