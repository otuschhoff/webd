package server

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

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
			router := newRequestRouter(&active, log.New(&diagnostic, "", 0), ":443")
			handler := accessLogMiddleware(router, log.New(&access, "", 0), nil)
			req := httptest.NewRequest(http.MethodGet, "https://frontend.example"+tt.path+"?q=1", nil)
			req.RemoteAddr = "203.0.113.9:43210"
			req.Header.Set("X-Forwarded-For", "192.0.2.1")
			req.Header.Set("User-Agent", "quoted \"agent\"")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != tt.status || w.Body.String() != tt.body ||
				w.Header().Get("Content-Type") != "text/plain; charset=utf-8" ||
				w.Header().Get("X-Content-Type-Options") != "nosniff" {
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
