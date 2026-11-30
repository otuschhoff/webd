package server

import (
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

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
	router := newRequestRouter(&active, log.New(io.Discard, "", 0), ":443")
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
		{name: "exact limit unchanged", body: limit, length: -1, wantRead: len(limit)},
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
		closeErr error
	}{
		{name: "read error", readErr: failure},
		{name: "close error", closeErr: failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reader io.Reader = strings.NewReader("<head>")
			if tc.readErr != nil {
				reader = failingHTMLReader{tc.readErr}
			}
			body := &countingBody{Reader: reader, closeErr: tc.closeErr}
			resp := testHTMLResponse(body, -1)
			if err := rewriteHTMLBaseHref(resp, "/ui", "/backend"); !errors.Is(err, failure) {
				t.Fatalf("rewrite error = %v, want %v", err, failure)
			}
			if err := resp.Body.Close(); err != nil || body.closes != 1 {
				t.Fatalf("close error=%v, upstream closes=%d", err, body.closes)
			}
		})
	}
}

type failingHTMLReader struct{ err error }

func (r failingHTMLReader) Read([]byte) (int, error) { return 0, r.err }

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
