package server

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestRouteTrieMatch_LongestPrefixWins(t *testing.T) {
	routes := []routeProxy{
		{prefix: "/"},
		{prefix: "/api"},
		{prefix: "/api/v1"},
		{prefix: "/api/v1/private"},
		{prefix: "/app"},
	}
	trie := buildRouteTrie(routes)

	cases := []struct {
		path string
		want string
	}{
		{path: "/", want: "/"},
		{path: "/unknown", want: "/"},
		{path: "/api", want: "/api"},
		{path: "/apiculture", want: "/"},
		{path: "/api/foo", want: "/api"},
		{path: "/api/v1", want: "/api/v1"},
		{path: "/api/v1/x", want: "/api/v1"},
		{path: "/api/v1/private", want: "/api/v1/private"},
		{path: "/api/v1/private/x", want: "/api/v1/private"},
		{path: "/app/x", want: "/app"},
	}

	for _, tc := range cases {
		r := trie.match(tc.path)
		if r == nil {
			t.Fatalf("match(%q) returned nil, want prefix %q", tc.path, tc.want)
		}
		if r.prefix != tc.want {
			t.Fatalf("match(%q) = %q, want %q", tc.path, r.prefix, tc.want)
		}
	}
}

func TestRouteTrieMatch_NoRootRouteReturnsNil(t *testing.T) {
	routes := []routeProxy{
		{prefix: "/api"},
		{prefix: "/app"},
	}
	trie := buildRouteTrie(routes)

	if got := trie.match("/no-match"); got != nil {
		t.Fatalf("match(/no-match) = %q, want nil", got.prefix)
	}
}

func TestRouteTrieMatch_RedirectAndFallbackRoutesCoexist(t *testing.T) {
	t.Parallel()

	routes := []routeProxy{
		{prefix: "/", redirectTarget: "/home"},
		{prefix: "///"},
		{prefix: "/app"},
		{prefix: "/app/", redirectTarget: "/welcome"},
		{prefix: "/app/admin"},
	}
	for _, order := range []string{"original", "reversed"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			ordered := slices.Clone(routes)
			if order == "reversed" {
				slices.Reverse(ordered)
			}
			trie := buildRouteTrie(ordered)
			for _, tc := range []struct{ path, prefix, redirect string }{
				{path: "/", prefix: "/", redirect: "/home"},
				{path: "/unknown", prefix: "///"},
				{path: "/application", prefix: "///"},
				{path: "/app", prefix: "/app/", redirect: "/welcome"},
				{path: "/app///", prefix: "/app/", redirect: "/welcome"},
				{path: "/app/settings", prefix: "/app"},
				{path: "/app/admin", prefix: "/app/admin"},
			} {
				got := trie.match(tc.path)
				if got == nil || got.prefix != tc.prefix || got.redirectTarget != tc.redirect {
					t.Errorf("match(%q) = %#v, want prefix %q and redirect %q", tc.path, got, tc.prefix, tc.redirect)
				}
			}
		})
	}
}

func TestBuildRouteProxies_RedirectAndHandlerCoexistForSamePrefix(t *testing.T) {
	cfg := &Config{Routes: []Route{{
		Path:     "/",
		Redirect: "/polarion",
		Handler:  &Handler{Protocol: "http", Hostname: "example.com", Port: 80},
	}}}

	routes, err := buildRouteProxies(cfg, nil)
	if err != nil {
		t.Fatalf("buildRouteProxies() error = %v", err)
	}

	matcher := newRouteSet(routes).matcher
	rootRoute := matcher.match("/")
	if rootRoute == nil || rootRoute.redirectTarget != "/polarion" {
		t.Fatalf("match(/) = %#v, want redirect route for /", rootRoute)
	}

	fallbackRoute := matcher.match("/foo")
	if fallbackRoute == nil || fallbackRoute.proxy == nil {
		t.Fatalf("match(/foo) = %#v, want fallback proxy route", fallbackRoute)
	}
}

func TestPairedRouteDispatch(t *testing.T) {
	t.Parallel()

	trie := buildRouteTrie([]routeProxy{
		{prefix: "/app", localHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})},
		{prefix: "/app/", redirectTarget: "/welcome", allowedIPv4Ranges: []IPv4Range{{Start: 0xc0000201, End: 0xc0000201}}},
	})
	for _, tc := range []struct {
		name, path, peer, location string
		status                     int
	}{
		{name: "exact redirect", path: "/app/", peer: "192.0.2.1:1234", location: "/welcome", status: http.StatusMovedPermanently},
		{name: "denied exact path does not fall back", path: "/app", peer: "192.0.2.2:1234", status: http.StatusForbidden},
		{name: "descendant uses handler policy", path: "/app/settings", peer: "192.0.2.2:1234", status: http.StatusNoContent},
		{name: "sibling is unmatched", path: "/application", peer: "192.0.2.1:1234", status: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.RemoteAddr = tc.peer
			w := httptest.NewRecorder()
			if !handleRouteRequest(w, req, trie, testLogger()) {
				handleNotFoundRequest(w)
			}
			if w.Code != tc.status || w.Header().Get("Location") != tc.location {
				t.Fatalf("status = %d, Location = %q; want %d, %q", w.Code, w.Header().Get("Location"), tc.status, tc.location)
			}
		})
	}
}

func TestTransportCacheKey_DiffersByTLSAndTarget(t *testing.T) {
	a := Handler{Protocol: "https", Hostname: "api.local", Port: 443, IPv4Addresses: []string{"127.0.0.1"}}
	b := Handler{Protocol: "https", Hostname: "api.local", Port: 443, IPv4Addresses: []string{"127.0.0.2"}}
	c := Handler{Protocol: "http", Hostname: "api.local", Port: 443, IPv4Addresses: []string{"127.0.0.1"}}

	if transportCacheKey(a, true) == transportCacheKey(b, true) {
		t.Fatal("cache key should differ for different backend IP sets")
	}
	if transportCacheKey(a, true) == transportCacheKey(c, true) {
		t.Fatal("cache key should differ for different protocols")
	}
	if transportCacheKey(a, true) == transportCacheKey(a, false) {
		t.Fatal("cache key should differ by HTTP/2 setting")
	}
	d := a
	d.AbortiveClose = true
	if transportCacheKey(a, true) == transportCacheKey(d, true) {
		t.Fatal("cache key should differ by abortive_close setting")
	}
}

func TestBuildRouteProxies_NormalizesTrailingSlashForMatching(t *testing.T) {
	cfg := &Config{Routes: []Route{{Path: "/foo/", Redirect: "https://example.com/foo"}}}
	routes, err := buildRouteProxies(cfg, nil)
	if err != nil {
		t.Fatalf("buildRouteProxies() error = %v", err)
	}

	m := newRouteSet(routes).matcher
	for _, path := range []string{"/foo", "/foo/", "/foo/bar"} {
		r := m.match(path)
		if r == nil {
			t.Fatalf("match(%q) returned nil", path)
		}
		if r.prefix != "/foo" {
			t.Fatalf("match(%q) = %q, want %q", path, r.prefix, "/foo")
		}
	}
}

func TestRouteCanonicalizationPreventsAccessControlBypass(t *testing.T) {
	t.Parallel()

	var seenPath string
	trie := buildRouteTrie([]routeProxy{
		{
			prefix: "/",
			localHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seenPath = r.URL.Path
				w.WriteHeader(http.StatusOK)
			}),
		},
		{
			prefix:            "/admin",
			allowedIPv4Ranges: []IPv4Range{{Start: 0xc0000201, End: 0xc0000201}}, // 192.0.2.1
			localHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seenPath = r.URL.Path
				w.WriteHeader(http.StatusAccepted)
			}),
		},
	})

	for _, tc := range []struct {
		name     string
		target   string
		rawPath  string
		peer     string
		wantCode int
		wantPath string
	}{
		{name: "double slash blocked for disallowed IP", target: "//admin/secret", peer: "192.0.2.2:1234", wantCode: http.StatusForbidden},
		{name: "dot segment blocked for disallowed IP", target: "/./admin/secret", peer: "192.0.2.2:1234", wantCode: http.StatusForbidden},
		{name: "double slash canonicalized for allowed IP", target: "//admin//secret", peer: "192.0.2.1:1234", wantCode: http.StatusAccepted, wantPath: "/admin/secret"},
		{name: "parent traversal rejected", target: "/foo/../admin/secret", peer: "192.0.2.2:1234", wantCode: http.StatusBadRequest},
		{name: "encoded parent traversal rejected", target: "/admin/secret", rawPath: "/foo/%2e%2e/admin/secret", peer: "192.0.2.2:1234", wantCode: http.StatusBadRequest},
		{name: "backslash parent traversal rejected", target: "/foo/..%5cadmin/secret", rawPath: "/foo/..%5cadmin/secret", peer: "192.0.2.2:1234", wantCode: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seenPath = ""
			req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
			req.URL.Path = tc.target
			req.URL.RawPath = tc.rawPath
			req.RemoteAddr = tc.peer
			w := httptest.NewRecorder()
			if !handleRouteRequest(w, req, trie, testLogger()) {
				handleNotFoundRequest(w)
			}
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", w.Code, tc.wantCode)
			}
			if tc.wantPath != "" && seenPath != tc.wantPath {
				t.Fatalf("forwarded path = %q, want %q", seenPath, tc.wantPath)
			}
		})
	}
}
