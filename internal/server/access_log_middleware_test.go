package server

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAccessLogURIMatchesURLRequestURI(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		url  url.URL
	}{
		{name: "empty"},
		{name: "asterisk", url: url.URL{Path: "*"}},
		{name: "escaped", url: url.URL{Path: "/a/b", RawPath: "/a%2fb", RawQuery: "q=%2B"}},
		{name: "invalid_raw_path", url: url.URL{Path: "/a b", RawPath: "/bad", ForceQuery: true}},
		{name: "opaque", url: url.URL{Scheme: "https", Opaque: "//example.com/a", RawQuery: "q=1"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var line strings.Builder
			uri := accessLogURI(&tt.url)
			writeAccessLogPrefix(&line, time.Time{}, "127.0.0.1", "GET", uri)
			_, got, ok := strings.Cut(line.String(), " u=")
			if want := tt.url.RequestURI(); !ok || got != want || uri.len() != len(want) {
				t.Fatalf("logged URI = %q (length %d), want %q", got, uri.len(), want)
			}
		})
	}
}

func TestAccessLogRecordsFirstFinalStatus(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	h := accessLogMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusCreated)
		w.WriteHeader(http.StatusNoContent)
	}), log.New(&out, "", 0), nil)
	logged := make(chan struct{})
	conn := serveLocalHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r)
		close(logged)
	}))
	writeLocalGET(t, conn)
	reader := bufio.NewReader(conn)
	for _, status := range []int{http.StatusEarlyHints, http.StatusCreated} {
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil || resp.StatusCode != status {
			t.Fatalf("status=%d, close=%v; want %d", resp.StatusCode, err, status)
		}
	}
	waitLocal(t, logged)
	if !strings.Contains(out.String(), " c=201 ") {
		t.Errorf("access log did not record final 201: %q", out.String())
	}
}

func TestAccessLogPreservesIncrementalProxyFlush(t *testing.T) {
	t.Parallel()

	release := make(chan struct{}, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if _, err := io.WriteString(w, "data: first\n\n"); err != nil {
			return
		}
		if err := http.NewResponseController(w).Flush(); err != nil {
			return
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		if _, err := io.WriteString(w, "data: second\n\n"); err != nil {
			return
		}
	}))
	t.Cleanup(backend.Close)
	defer close(release)
	proxy := testLocalProxy(t, backend.URL)
	conn := serveLocalHandler(t, accessLogMiddleware(proxy, testLogger(), nil))
	writeLocalGET(t, conn)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	prefix := make([]byte, len("data: first\n\n"))
	if _, readErr := io.ReadFull(resp.Body, prefix); readErr != nil || string(prefix) != "data: first\n\n" {
		t.Fatalf("first event before release = %q, err=%v", prefix, readErr)
	}
	release <- struct{}{}
	suffix, err := io.ReadAll(resp.Body)
	if err != nil || string(suffix) != "data: second\n\n" {
		t.Fatalf("remaining event = %q, err=%v", suffix, err)
	}
}

func TestRecorderControllersReportUnsupportedOperations(t *testing.T) {
	t.Parallel()

	rec := &statusRecorder{ResponseWriter: struct{ http.ResponseWriter }{httptest.NewRecorder()}}
	if err := http.NewResponseController(rec).Flush(); !errors.Is(err, http.ErrNotSupported) {
		t.Fatalf("flush error = %v, want unsupported", err)
	}
	if rec.status != 0 {
		t.Fatalf("unsupported flush set status %d", rec.status)
	}
}

func TestAccessLogMiddleware_LogsWebSocketStartAndCompletion(t *testing.T) {
	var out bytes.Buffer
	logger := log.New(&out, "", 0)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusSwitchingProtocols)
	})
	h := accessLogMiddleware(next, logger, nil)

	req := httptest.NewRequest(http.MethodGet, "http://example.test/ws", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("X-Forwarded-For", "192.0.2.44")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("User-Agent", "test-agent")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 access log lines, got %d: %q", len(lines), out.String())
	}
	if !strings.Contains(lines[0], " s=ws_start ") {
		t.Fatalf("first log line missing websocket start marker: %q", lines[0])
	}
	if !strings.Contains(lines[1], " c=101 ") {
		t.Fatalf("second log line missing completion status: %q", lines[1])
	}
	for _, line := range lines {
		if !strings.Contains(line, "203.0.113.9") || strings.Contains(line, "192.0.2.44") {
			t.Fatalf("expected the direct peer in log line: %q", line)
		}
	}
}

func TestAccessLogMiddleware_NonWebSocketLogsCompletionOnly(t *testing.T) {
	var out bytes.Buffer
	logger := log.New(&out, "", 0)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	h := accessLogMiddleware(next, logger, nil)

	req := httptest.NewRequest(http.MethodGet, "http://example.test/health", nil)
	req.RemoteAddr = "[2001:db8::1]:1234"
	req.Header.Set("X-Forwarded-For", "192.0.2.44")
	req.Header.Set("User-Agent", "test-agent")
	rec := httptest.NewRecorder()

	h.ServeHTTP(rec, req)

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 access log line, got %d: %q", len(lines), out.String())
	}
	if strings.Contains(lines[0], " s=ws_start ") {
		t.Fatalf("non-websocket request should not include websocket start marker: %q", lines[0])
	}
	if !strings.Contains(lines[0], " c=204 ") {
		t.Fatalf("completion log line missing status: %q", lines[0])
	}
	if !strings.Contains(lines[0], "2001:db8::1") || strings.Contains(lines[0], "192.0.2.44") {
		t.Fatalf("expected the direct peer in log line: %q", lines[0])
	}
}
