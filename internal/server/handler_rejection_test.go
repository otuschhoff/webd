package server

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func TestForbiddenDiagnosticQuoting(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, path, routePrefix, clientIP string
	}{
		{name: "empty"},
		{
			name: "quoted and non-ASCII",
			path: "/private/\"\\\r\n\t\u2028\u4e16\xff", routePrefix: "/private/\"\\\u4e16", clientIP: "2001:db8::1",
		},
		{
			name: "long path", path: "/private/" + strings.Repeat("\\\x00", 256), routePrefix: "/private",
			clientIP: "203.0.113.9",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var diagnostic bytes.Buffer
			req := httptest.NewRequest(http.MethodGet, "https://frontend.example/", nil)
			req.URL.Path = tt.path
			handleForbiddenRequest(
				httptest.NewRecorder(),
				req,
				tt.routePrefix,
				tt.clientIP,
				log.New(&diagnostic, "webd: ", 0),
			)
			want := fmt.Sprintf(
				"webd: access_denied path=%q route_prefix=%q client_ip=%q reason=client_ip_not_allowed\n",
				tt.path,
				tt.routePrefix,
				tt.clientIP,
			)
			if got := diagnostic.String(); got != want {
				t.Errorf("diagnostic = %q, want %q", got, want)
			}
		})
	}
}

func TestRouterRejectionResponsesAndLogs(t *testing.T) {
	t.Parallel()
	var active atomic.Pointer[routeSet]
	active.Store(newRouteSet([]routeProxy{{
		prefix: "/private", allowedIPv4Ranges: []IPv4Range{{Start: 0xc0000201, End: 0xc0000201}},
	}}))
	for _, tt := range []struct {
		path, body, accessSuffix, diagnostic string
		status                               int
	}{
		{
			path: "/missing", status: http.StatusNotFound, body: "404 page not found\n",
			accessSuffix: " i=203.0.113.9 x=GET u=/missing?q=1 c=404 b=19 d=",
		},
		{
			path: "/private", status: http.StatusForbidden, body: "Forbidden\n",
			accessSuffix: " i=203.0.113.9 x=GET u=/private?q=1 c=403 b=10 d=",
			diagnostic:   "access_denied path=\"/private\" route_prefix=\"/private\" client_ip=\"203.0.113.9\" reason=client_ip_not_allowed\n",
		},
	} {
		t.Run(tt.path[1:], func(t *testing.T) {
			t.Parallel()
			var access, diagnostic bytes.Buffer
			router := newRequestRouter(&active, log.New(&diagnostic, "", 0), ":443", nil)
			handler := accessLogMiddleware(router, log.New(&access, "", 0), nil)
			req := httptest.NewRequest(http.MethodGet, "https://frontend.example"+tt.path+"?q=1", nil)
			req.RemoteAddr = "203.0.113.9:43210"
			req.Header.Set("X-Forwarded-For", "192.0.2.1")
			req.Header.Set("User-Agent", "quoted \"agent\"")
			w := httptest.NewRecorder()
			w.Header().Set("Content-Length", "999")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			handler.ServeHTTP(w, req)
			wantHeader := http.Header{
				"Content-Type":           {"text/plain; charset=utf-8"},
				"X-Content-Type-Options": {"nosniff"},
				"Content-Encoding":       {"gzip"},
			}

			if w.Code != tt.status || w.Body.String() != tt.body || !reflect.DeepEqual(w.Header(), wantHeader) {
				t.Fatalf("rejection response = %d, %q, %v", w.Code, w.Body, w.Header())
			}
			if got := diagnostic.String(); got != tt.diagnostic {
				t.Errorf("diagnostic = %q, want %q", got, tt.diagnostic)
			}
			if got := access.String(); !strings.HasPrefix(got, "t=") ||
				!strings.Contains(got, tt.accessSuffix) || !strings.HasSuffix(got, " a=\"quoted \\\"agent\\\"\"\n") {
				t.Errorf("unexpected access log: %q", got)
			}
		})
	}
}

func TestRejectionHeadersAreIndependent(t *testing.T) {
	t.Parallel()
	first, second := httptest.NewRecorder(), httptest.NewRecorder()
	handleNotFoundRequest(first)
	handleNotFoundRequest(second)

	first.Header().Add("Content-Type", "extra")
	if got := first.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("appending to Content-Type changed X-Content-Type-Options to %q", got)
	}
	options := first.Header().Values("X-Content-Type-Options")
	if len(options) != 1 {
		t.Fatalf("X-Content-Type-Options = %q, want one value", options)
	}
	options[0] = "changed"
	if got := second.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("mutating one response changed a second response's header to %q", got)
	}
}
