package server

import (
	"crypto/tls"
	"net/http"
	"net/http/httputil"
	"net/url"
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

func TestHandleProxyForwardedHeaders_AppendsForwardedHeader(t *testing.T) {
	req := &http.Request{
		Header:     make(http.Header),
		Host:       "frontend.example.test",
		RemoteAddr: "203.0.113.9:50123",
	}
	req.Header.Set("Forwarded", `for=198.51.100.20;proto=http`)

	handleProxyForwardedHeaders(req, "/apps/demo")

	if got := req.Header.Get("Forwarded"); got != `for=198.51.100.20;proto=http, for="203.0.113.9";host="frontend.example.test";proto=http` {
		t.Fatalf("Forwarded = %q, want appended value", got)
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

func TestConfigureRouteProxyDirector_SetsForwardedPrefix(t *testing.T) {
	proxy := &httputil.ReverseProxy{}
	target := &url.URL{Scheme: "http", Host: "backend.internal:8080", Path: "/base"}
	configureRouteProxyDirector(proxy, target, "/apps/demo", "")

	req := &http.Request{
		Header:     make(http.Header),
		Host:       "frontend.example.test",
		RemoteAddr: "203.0.113.9:50123",
		URL: &url.URL{
			Path:    "/apps/demo/api/v1/items",
			RawPath: "/apps/demo/api/v1/items",
		},
	}

	proxy.Director(req)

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
