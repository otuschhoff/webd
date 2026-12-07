package server

import (
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestBuildRouteProxiesOutput(t *testing.T) {
	t.Parallel()

	upstream := &Handler{Protocol: "https", Hostname: "upstream.example", Port: 443, Path: "/base"}
	websocket := &Handler{Protocol: "wss", Hostname: upstream.Hostname, Port: upstream.Port, Path: "/socket"}
	cfg := &Config{Routes: []Route{
		{Path: "/", Redirect: " /home ", Handler: upstream},
		{
			Path: " /api/ ", Handler: upstream, WebsocketHandler: websocket, RewriteHost: "rewritten.example",
			AllowedIPv4Ranges: []IPv4Range{{Start: 2, End: 3}, {Start: 1, End: 2}},
			RewriteLocation:   &RewriteLocation{Match: "^/old$", Replace: "/new"},
		},
		{Path: "/file", Handler: &Handler{Protocol: " FILE ", Path: "."}},
	}}
	routes, err := buildRouteProxies(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeRouteProxies(routes) })
	if len(routes) != 4 {
		t.Fatalf("got %d routes, want 4", len(routes))
	}
	if routes[0].prefix != "/file" || routes[0].localHandler == nil || routes[1].prefix != "/api" {
		t.Fatalf("unexpected file/API route output: %+v", routes[:2])
	}
	if routes[2].prefix != "/" || routes[2].redirectTarget != "/home" || routes[3].prefix != "/" {
		t.Fatalf("unexpected root route output: %+v", routes[2:])
	}
	api := routes[1]
	assertRouteProxy(t, api.proxy, "/base/item", true)
	assertRouteProxy(t, api.websocketProxy, "/socket/item", false)
	if routes[3].proxy == nil || api.proxy.Transport != routes[3].proxy.Transport {
		t.Fatal("matching HTTP backends did not share the build's transport")
	}
	if !slices.Equal(api.allowedIPv4Ranges, []IPv4Range{{Start: 1, End: 3}}) {
		t.Fatalf("allow-list = %v, want merged range [1,3]", api.allowedIPv4Ranges)
	}
}

func assertRouteProxy(t *testing.T, proxy *httputil.ReverseProxy, path string, wantHTTP2 bool) {
	t.Helper()
	if proxy == nil || proxy.BufferPool == nil || proxy.ErrorHandler == nil {
		t.Fatal("reverse proxy construction is incomplete")
	}
	transport, ok := proxy.Transport.(*http.Transport)
	if !ok || transport.ForceAttemptHTTP2 != wantHTTP2 {
		t.Fatalf("unexpected transport %T for path %q, HTTP/2=%t", proxy.Transport, path, wantHTTP2)
	}
	req := httptest.NewRequest(http.MethodGet, "https://frontend.example/api/item?q=1", nil)
	proxy.Rewrite(&httputil.ProxyRequest{Out: req})
	if req.URL.Path != path || req.URL.RawQuery != "q=1" || req.Host != "rewritten.example" {
		t.Fatalf("rewrite produced URL=%s Host=%q", req.URL, req.Host)
	}
	resp := &http.Response{Header: http.Header{"Location": {"/old"}}, Request: req}
	if err := proxy.ModifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	if got := resp.Header.Get("Location"); got != "/new" {
		t.Fatalf("Location = %q, want /new", got)
	}
}

func TestBuildRouteProxiesRejectsPartialOutput(t *testing.T) {
	t.Parallel()

	httpBackend := &Handler{Protocol: "http", Hostname: "upstream.example", Port: 80}
	badTrust := &Handler{Protocol: "https", TrustedCA: &TrustedCA{Name: "invalid", File: "testdata/missing-cert.pem"}}
	for _, tc := range []struct {
		name string
		bad  Route
		want string
	}{
		{name: "missing handler", want: `route for path "/bad" has no handler`},
		{
			name: "invalid location pattern",
			bad:  Route{Handler: badTrust, RewriteLocation: &RewriteLocation{Match: "["}},
			want: `compile rewrite_location.match for path "/bad"`,
		},
		{
			name: "invalid http trust", bad: Route{Handler: badTrust},
			want: `configure transport for path "/bad": load trusted_ca "invalid"`,
		},
		{
			name: "invalid websocket trust", bad: Route{Handler: httpBackend, WebsocketHandler: badTrust},
			want: `configure websocket transport for path "/bad": load trusted_ca "invalid"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.bad.Path = "bad/"
			cfg := &Config{Routes: []Route{{Path: "/", Handler: httpBackend}, tc.bad}}
			routes, err := buildRouteProxies(cfg, nil)
			if routes != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("routes = %v, error = %v; want nil routes and %q", routes, err, tc.want)
			}
		})
	}
}

func TestCloseRouteProxies(t *testing.T) {
	t.Parallel()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(backend.Close)
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	proxy := &httputil.ReverseProxy{Transport: transport}

	closer := &countingRouteTransport{}
	custom := &httputil.ReverseProxy{Transport: closer}
	routes := []routeProxy{
		{proxy: proxy, websocketProxy: proxy},
		{proxy: custom},
		{proxy: &httputil.ReverseProxy{}, websocketProxy: custom},
	}
	assertConnectionReuse(t, transport, backend.URL, false)
	assertConnectionReuse(t, transport, backend.URL, true)
	closeRouteProxies(routes)
	assertConnectionReuse(t, transport, backend.URL, false)
	if closer.calls != 2 {
		t.Fatalf("custom transport received %d cleanup calls, want one per proxy", closer.calls)
	}
}

func assertConnectionReuse(t *testing.T, tr *http.Transport, url string, want bool) {
	t.Helper()
	got := make(chan bool, 1)
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { got <- info.Reused },
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case reused := <-got:
		if reused != want {
			t.Fatalf("connection reused = %t, want %t", reused, want)
		}
	default:
		t.Fatal("round trip did not report a connection")
	}
}

type countingRouteTransport struct {
	calls int
}

func (*countingRouteTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("unexpected round trip")
}

func (t *countingRouteTransport) CloseIdleConnections() {
	t.calls++
}

func TestRequestRouterOnHTTPAndHTTPS(t *testing.T) {
	t.Parallel()

	var active atomic.Pointer[routeSet]
	active.Store(newRouteSet([]routeProxy{
		{prefix: "/", redirectTarget: "/home"},
		{prefix: "/", localHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
		})},
		{prefix: "/old", redirectTarget: "/new"},
	}))
	router := newRequestRouter(&active, log.New(io.Discard, "", 0), ":443", func(host string) bool {
		return host == "example.test"
	})
	cleartext := httptest.NewServer(router)
	t.Cleanup(cleartext.Close)
	secure := httptest.NewTLSServer(router)
	t.Cleanup(secure.Close)

	for _, tc := range []struct {
		name     string
		server   *httptest.Server
		path     string
		location string
		status   int
	}{
		{name: "cleartext preserves path and query", server: cleartext, path: "/old?q=1", location: "https://example.test/old?q=1", status: http.StatusMovedPermanently},
		{name: "root redirect under tls", server: secure, path: "/", location: "/home", status: http.StatusMovedPermanently},
		{name: "root fallback under tls", server: secure, path: "/other", status: http.StatusAccepted},
		{name: "more specific redirect under tls", server: secure, path: "/old", location: "/new", status: http.StatusMovedPermanently},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := *tc.server.Client()
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tc.server.URL+tc.path, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "example.test"
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if err := resp.Body.Close(); err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.status || resp.Header.Get("Location") != tc.location {
				t.Errorf("got status %d, Location %q; want %d, %q",
					resp.StatusCode, resp.Header.Get("Location"), tc.status, tc.location)
			}
		})
	}
}

func TestHTTPToHTTPSRedirectHostValidation(t *testing.T) {
	t.Parallel()

	var active atomic.Pointer[routeSet]
	active.Store(newRouteSet(nil))
	router := newRequestRouter(&active, log.New(io.Discard, "", 0), ":443", func(host string) bool {
		return host == "example.test"
	})

	for _, tc := range []struct {
		name         string
		host         string
		wantStatus   int
		wantLocation string
		wantVary     string
		wantCache    string
	}{
		{
			name:         "allowed host redirects with cache guards",
			host:         "example.test",
			wantStatus:   http.StatusMovedPermanently,
			wantLocation: "https://example.test/path?q=1",
			wantVary:     "Host",
			wantCache:    "no-store",
		},
		{
			name:       "untrusted host rejected",
			host:       "evil.example",
			wantStatus: http.StatusMisdirectedRequest,
		},
		{
			name:       "empty host rejected",
			host:       "",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "malformed host with path separator rejected",
			host:       "example.test/evil",
			wantStatus: http.StatusBadRequest,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "http://example.test/path?q=1", nil)
			req.Host = tc.host
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", w.Code, tc.wantStatus)
			}
			if got := w.Header().Get("Location"); got != tc.wantLocation {
				t.Fatalf("Location = %q, want %q", got, tc.wantLocation)
			}
			if tc.wantVary != "" && w.Header().Get("Vary") != tc.wantVary {
				t.Fatalf("Vary = %q, want %q", w.Header().Get("Vary"), tc.wantVary)
			}
			if tc.wantCache != "" && w.Header().Get("Cache-Control") != tc.wantCache {
				t.Fatalf("Cache-Control = %q, want %q", w.Header().Get("Cache-Control"), tc.wantCache)
			}
		})
	}
}

func TestConfigureRouteProxyRewritePreventsBasePathEscape(t *testing.T) {
	t.Parallel()

	upstream := &Handler{Protocol: "http", Hostname: "127.0.0.1", Port: 8080, Path: "/api/v1"}
	routes, err := buildRouteProxies(&Config{Routes: []Route{{Path: "/api", Handler: upstream}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeRouteProxies(routes) })
	proxy := routes[0].proxy

	for _, tc := range []struct {
		name        string
		path        string
		rawPath     string
		wantPath    string
		wantRawPath string
	}{
		{
			name:        "preserves normal encoded path",
			path:        "/api/item name",
			rawPath:     "/api/item%20name",
			wantPath:    "/api/v1/item name",
			wantRawPath: "/api/v1/item%20name",
		},
		{
			name:        "clamps parent traversal inside target base path",
			path:        "/api/../../admin",
			wantPath:    "/api/v1/admin",
			wantRawPath: "",
		},
		{
			name:        "strips encoded traversal in RawPath",
			path:        "/api/../../admin",
			rawPath:     "/api/%2e%2e/%2e%2e/admin",
			wantPath:    "/api/v1/admin",
			wantRawPath: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
			req.URL.Path = tc.path
			req.URL.RawPath = tc.rawPath
			proxy.Rewrite(&httputil.ProxyRequest{Out: req})
			if req.URL.Path != tc.wantPath || req.URL.RawPath != tc.wantRawPath {
				t.Fatalf("got Path=%q RawPath=%q; want Path=%q RawPath=%q",
					req.URL.Path, req.URL.RawPath, tc.wantPath, tc.wantRawPath)
			}
		})
	}
}

func TestNormalizeIPv4RangesOrdinaryOverlapAndAdjacency(t *testing.T) {
	t.Parallel()

	input := []IPv4Range{{Start: 20, End: 30}, {Start: 4, End: 10}, {Start: 8, End: 13}, {Start: 14, End: 15}}
	snapshot := slices.Clone(input)
	want := []IPv4Range{{Start: 4, End: 15}, {Start: 20, End: 30}}
	if got := normalizeIPv4Ranges(input); !slices.Equal(got, want) {
		t.Errorf("normalized ranges = %v, want %v", got, want)
	}
	if !slices.Equal(input, snapshot) {
		t.Errorf("input changed: got %v, want %v", input, snapshot)
	}
}

func TestNormalizeIPv4RangesAtMaximumEndpoint(t *testing.T) {
	t.Parallel()

	const maxIPv4 = ^uint32(0)
	input := []IPv4Range{
		{Start: maxIPv4 - 15, End: maxIPv4},
		{Start: maxIPv4 - 11, End: maxIPv4 - 8},
		{Start: maxIPv4, End: maxIPv4},
		{Start: maxIPv4 - 21, End: maxIPv4 - 16},
		{Start: maxIPv4 - 25, End: maxIPv4 - 23},
	}
	want := []IPv4Range{{Start: maxIPv4 - 25, End: maxIPv4 - 23}, {Start: maxIPv4 - 21, End: maxIPv4}}
	if got := normalizeIPv4Ranges(input); !slices.Equal(got, want) {
		t.Fatalf("normalized ranges = %v, want %v", got, want)
	}
}

func TestRewriteHTMLBaseHrefBodyContract(t *testing.T) {
	t.Parallel()

	const input = `<html><head><title>demo</title></head><body>ok</body></html>`
	const rewritten = `<html><head><base href="/ui/"><title>demo</title></head><body>ok</body></html>`
	for _, tc := range []struct {
		name        string
		contentType string
		encoding    string
		want        string
		wantClosed  bool
	}{
		{name: "plain html", contentType: "text/html; charset=utf-8", want: rewritten, wantClosed: true},
		{name: "other content", contentType: "text/plain", want: input},
		{name: "encoded html", contentType: "text/html", encoding: "gzip", want: input},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &countingBody{Reader: strings.NewReader(input)}
			resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: body, ContentLength: int64(len(input))}
			resp.Header.Set("Content-Type", tc.contentType)
			resp.Header.Set("Content-Encoding", tc.encoding)
			if err := rewriteHTMLBaseHref(resp, "/ui", "/backend"); err != nil {
				t.Fatal(err)
			}
			if gotClosed := body.closes > 0; gotClosed != tc.wantClosed {
				t.Errorf("upstream body closed before downstream read = %t, want %t", gotClosed, tc.wantClosed)
			}
			got, readErr := io.ReadAll(resp.Body)
			if err := errors.Join(readErr, resp.Body.Close()); err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want || resp.ContentLength != int64(len(tc.want)) || body.closes != 1 {
				t.Errorf("got body %q, length %d and %d upstream closes; want %q, %d and 1",
					got, resp.ContentLength, body.closes, tc.want, len(tc.want))
			}
		})
	}
}

type countingBody struct {
	io.Reader
	closes   int
	closeErr error
}

func (b *countingBody) Close() error {
	b.closes++
	return b.closeErr
}

func TestProxyPoolFixedBufferSize(t *testing.T) {
	t.Parallel()

	var pool byteSlicePool
	for _, size := range []int{proxyBufferSize - 1, 2 * proxyBufferSize, proxyBufferSize} {
		pool.Put(make([]byte, size))
		buf := pool.Get()
		if len(buf) != proxyBufferSize || cap(buf) != proxyBufferSize {
			t.Fatalf("after returning %d bytes, buffer len/cap = %d/%d", size, len(buf), cap(buf))
		}
	}
}

func TestRewriteHTMLBoundsAndMetadata(t *testing.T) {
	t.Parallel()

	const start = `<html><head><base href="/ui/"></head>`
	const end = `</html>`
	limit := start + strings.Repeat("x", maxHTMLRewriteBytes-len(start)-len(end)) + end
	for _, tc := range []struct {
		name        string
		body        string
		length      int64
		status      int
		rangeHeader string
		wantChange  bool
		wantRead    int
	}{
		{name: "known oversized", body: limit + "y", length: int64(len(limit) + 1)},
		{name: "unknown oversized", body: limit + "yz", length: -1, wantRead: len(limit) + 1},
		{name: "understated oversized", body: limit + "yz", length: 64, wantRead: len(limit) + 1},
		{name: "exact limit unchanged", body: limit, length: -1, wantRead: len(limit)},
		{name: "exact known limit unchanged", body: limit, length: int64(len(limit)), wantRead: len(limit)},
		{name: "at limit rewritten", body: strings.Replace(limit, "/ui/", "/xx/", 1), length: -1, wantRead: len(limit), wantChange: true},
		{name: "partial response", body: "<head>", length: -1, status: http.StatusPartialContent},
		{name: "content range header", body: "<head>", length: -1, rangeHeader: "bytes 0-5/80"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := strings.NewReader(tc.body)
			body := &countingBody{Reader: src}
			resp := testHTMLResponse(body, tc.length)
			if tc.status != 0 {
				resp.StatusCode = tc.status
			}
			resp.Header.Set("Content-Range", tc.rangeHeader)
			if err := rewriteHTMLBaseHref(resp, "/ui", "/backend"); err != nil {
				t.Fatal(err)
			}
			if consumed := len(tc.body) - src.Len(); consumed != tc.wantRead {
				t.Fatalf("read %d bytes before proxy copy, want %d", consumed, tc.wantRead)
			}
			got, readErr := io.ReadAll(resp.Body)
			if err := errors.Join(readErr, resp.Body.Close()); err != nil || body.closes != 1 {
				t.Fatalf("read/close error=%v, upstream closes=%d", err, body.closes)
			}
			if tc.wantChange {
				if string(got) != limit || resp.ContentLength != int64(len(limit)) ||
					resp.Header.Get("Content-Length") != strconv.Itoa(len(limit)) {
					t.Fatal("rewrite did not preserve all bytes or update length")
				}
				if resp.Header.Get("Etag") != "" || resp.Header.Get("Content-Digest") != "" ||
					resp.Header.Get("Accept-Ranges") != "" || len(resp.Trailer) != 0 || len(resp.TransferEncoding) != 0 {
					t.Fatalf("rewrite left stale representation metadata: %v", resp.Header)
				}
			} else if string(got) != tc.body || resp.ContentLength != tc.length || resp.Header.Get("Etag") != `"upstream"` {
				t.Fatal("unchanged response lost bytes or metadata")
			}
		})
	}
}

func TestRewriteHTMLBodyFailureOwnership(t *testing.T) {
	t.Parallel()

	failure := errors.New("body failed")
	for _, tc := range []struct {
		name     string
		readErr  error
		data     string
		length   int64
		closeErr error
	}{
		{name: "unknown length read error", length: -1, readErr: failure},
		{name: "declared body with read error", length: 6, readErr: failure, data: "<head>"},
		{
			name: "sentinel byte with read error", length: maxHTMLRewriteBytes, readErr: failure,
			data: strings.Repeat("x", maxHTMLRewriteBytes+1),
		},
		{name: "close error", length: 6, closeErr: failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reader io.Reader = strings.NewReader("<head>")
			if tc.readErr != nil {
				reader = &failingHTMLReader{data: strings.NewReader(tc.data), err: tc.readErr}
			}
			body := &countingBody{Reader: reader, closeErr: tc.closeErr}
			resp := testHTMLResponse(body, tc.length)
			if err := rewriteHTMLBaseHref(resp, "/ui", "/backend"); !errors.Is(err, failure) {
				t.Fatalf("rewrite error = %v, want %v", err, failure)
			}
			if err := resp.Body.Close(); err != nil || body.closes != 1 {
				t.Fatalf("close error=%v, upstream closes=%d", err, body.closes)
			}
		})
	}
}

type failingHTMLReader struct {
	data *strings.Reader
	err  error
}

func (r *failingHTMLReader) Read(p []byte) (int, error) {
	n, err := r.data.Read(p)
	if r.data.Len() == 0 {
		return n, r.err
	}
	return n, err
}

func testHTMLResponse(body io.ReadCloser, length int64) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK, Body: body, ContentLength: length,
		Header: http.Header{
			"Content-Type":   {"text/html"},
			"Etag":           {`"upstream"`},
			"Content-Digest": {"old"},
			"Accept-Ranges":  {"bytes"},
		},
		Trailer:          http.Header{"Content-Digest": {"old"}},
		TransferEncoding: []string{"chunked"},
	}
}
