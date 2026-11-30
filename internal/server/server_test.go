package server

import (
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRequestRouterOnHTTPAndHTTPS(t *testing.T) {
	t.Parallel()

	var active atomic.Value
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
			resp := &http.Response{Header: make(http.Header), Body: body, ContentLength: int64(len(input))}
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
	closes int
}

func (b *countingBody) Close() error {
	b.closes++
	return nil
}
