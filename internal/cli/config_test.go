package cli

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"webd/internal/app"
	"webd/internal/server"
)

func TestSourceToRuntime(t *testing.T) {
	t.Parallel()

	t.Run("checked-in example", func(t *testing.T) {
		t.Parallel()
		cfg := loadRuntimeFixture(t, "../../config.example.yaml")
		if len(cfg.Routes) != 2 {
			t.Fatalf("runtime routes = %+v, want the example API and fallback routes", cfg.Routes)
		}
		api, fallback := cfg.Routes[0], cfg.Routes[1]
		if api.Path != "/api/" || fallback.Path != "/" {
			t.Fatalf("runtime paths = %q, %q, want /api/ and /", api.Path, fallback.Path)
		}
		assertFixtureHandler(t, api.Handler, "http", 8080, "/api/v1/")
		assertFixtureHandler(t, api.WebsocketHandler, "ws", 8080, "/api/v1/")
		assertFixtureHandler(t, fallback.Handler, "http", 3000, "")
		wantRanges := []server.IPv4Range{
			{Start: 0x7f000001, End: 0x7f000001}, // 127.0.0.1
			{Start: 0x0a000000, End: 0x0affffff}, // 10.0.0.0/8
		}
		if !slices.Equal(api.AllowedIPv4Ranges, wantRanges) {
			t.Errorf("API allow-list = %+v, want %+v", api.AllowedIPv4Ranges, wantRanges)
		}
	})

	t.Run("dual targets emit separate redirect-first routes", func(t *testing.T) {
		t.Parallel()
		cfg := loadRuntimeFixture(t, "testdata/dual_target.yaml")
		wantPaths := []string{"/", "/", "/legacy/", "/legacy/", "/alternate"}
		if len(cfg.Routes) != len(wantPaths) {
			t.Fatalf("runtime routes = %+v, want five routes", cfg.Routes)
		}
		for i, want := range wantPaths {
			if got := cfg.Routes[i].Path; got != want {
				t.Errorf("route %d path = %q, want %q", i, got, want)
			}
		}
		for i, want := range map[int]string{
			0: "https://www.example.test/",
			2: "https://www.example.test/new/",
		} {
			r := cfg.Routes[i]
			if r.Redirect != want || r.Handler != nil || r.WebsocketHandler != nil {
				t.Errorf("route %d = %+v, want redirect-only route to %s", i, r, want)
			}
		}
		for _, i := range []int{1, 3, 4} {
			if got := cfg.Routes[i].Redirect; got != "" {
				t.Errorf("handler route %d has redirect %q", i, got)
			}
		}
		assertFixtureHandler(t, cfg.Routes[1].Handler, "http", 8080, "/home")
		assertFixtureHandler(t, cfg.Routes[1].WebsocketHandler, "ws", 8080, "/home")
		assertFixtureHandler(t, cfg.Routes[3].Handler, "http", 8081, "/legacy")
		assertFixtureHandler(t, cfg.Routes[4].Handler, "http", 8082, "/alternate")
		if cfg.Routes[3].WebsocketHandler != nil {
			t.Error("legacy route derived a WebSocket handler despite websocket: false")
		}
		if cfg.Routes[2].RewriteBaseHref != nil || cfg.Routes[3].RewriteBaseHref == nil || *cfg.Routes[3].RewriteBaseHref {
			t.Error("rewrite_base_href: false should apply only to the paired handler")
		}
		wantRanges := []server.IPv4Range{{Start: 0xc0000200, End: 0xc00002ff}} // 192.0.2.0/24
		for _, i := range []int{2, 3} {
			if got := cfg.Routes[i].AllowedIPv4Ranges; !slices.Equal(got, wantRanges) {
				t.Errorf("route %d allow-list = %+v, want %+v", i, got, wantRanges)
			}
		}
	})
}

func TestLoadSourceSchemaBoundary(t *testing.T) {
	t.Parallel()

	const source = "routes:\n  - path: /old\n    redirect: /new\n"
	src := filepath.Join(cliTestDir(t), "source.yaml")
	writeCLITestFile(t, src, source+"    unknown: true\n")
	_, err := Load(src)
	assertCLIError(t, err, "against json schema")
	writeCLITestFile(t, src, source+"    websocket: false\n")
	if _, err := Load(src); err != nil {
		t.Fatal(err)
	}
}

func TestValidateSourceRoute(t *testing.T) {
	t.Parallel()

	disabledRewrite := false
	tests := []struct {
		name  string
		route Route
		want  string
	}{
		{
			name:  "handler syntax precedes redirect and allow list",
			route: Route{Handler: "relative", Redirect: "?query", AllowedIPv4: []string{"bad"}},
			want:  `invalid handler for path "/": "relative"`,
		},
		{
			name:  "redirect syntax precedes redirect options",
			route: Route{Redirect: "//example.test/path", AbortiveClose: true},
			want:  `invalid redirect for path "/": "//example.test/path"`,
		},
		{
			name:  "redirect abortive close precedes allow list",
			route: Route{Redirect: "/new", AbortiveClose: true, AllowedIPv4: []string{"bad"}},
			want:  `abortive_close cannot be used with redirect for path "/"`,
		},
		{
			name:  "allow list precedes trust",
			route: Route{Redirect: "new", AllowedIPv4: []string{"::ffff:192.0.2.1"}, TrustedCA: &TrustedCA{}},
			want:  `invalid allowed_ipv4 for path "/": invalid IPv4 address "::ffff:192.0.2.1"`,
		},
		{
			name:  "inverted range",
			route: Route{Redirect: "/new", AllowedIPv4: []string{"192.0.2.2 - 192.0.2.1"}},
			want:  `invalid allowed_ipv4 for path "/": range start is greater than range end in "192.0.2.2 - 192.0.2.1"`,
		},
		{
			name: "trusted ca fields precede insecure",
			route: Route{
				Path:      " /old ",
				Handler:   "http://example.test",
				TrustedCA: &TrustedCA{Name: "test"},
				Insecure:  true,
			},
			want: `trusted_ca.cert_path is required for path "/old"`,
		},
		{
			name: "paired redirect does not skip handler rewrite validation",
			route: Route{
				Handler:         "http://example.test",
				Redirect:        "/new",
				RewriteBaseHref: &disabledRewrite,
				RewriteLocation: &RewriteLocation{},
			},
			want: `rewrite_location.match is required for path "/"`,
		},
		{
			name: "dual target with websocket and IPv4 list",
			route: Route{
				Handler:     "http://example.test",
				Redirect:    "new",
				Websocket:   &WebsocketValue{url: "ws://example.test/ws"},
				RewriteHost: "example.test:8080",
				AllowedIPv4: []string{" 192.0.2.1 ", "192.0.2.1/24", "192.0.2.2 - 192.0.2.3"},
			},
		},
		{
			name:  "file browse with redirect accepted at source stage",
			route: Route{Handler: "file://localhost/srv/site", Redirect: "/new", Browse: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := Validate(&Config{Routes: []Route{tt.route, {Path: "later-invalid-path"}}})
			want := tt.want
			if want == "" {
				want = `path must begin with '/': "later-invalid-path"`
			}
			if err == nil || err.Error() != want {
				t.Errorf("Validate() = %v, want %q", err, want)
			}
		})
	}
}

func TestLoadRejectsDuplicateNormalizedRouteTargets(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, source, want string
	}{
		{name: "overlapping glob handlers", source: `routes:
  - path: /{app,api}
    handler: http://127.0.0.1
  - path: /app/
    handler: http://127.0.0.2
`, want: `route 3: duplicate handler for path "/app"`},
		{name: "root redirects", source: `routes:
  - path: ""
    redirect: /one
  - path: "///"
    redirect: /two
`, want: `route 2: duplicate redirect for path "/"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(cliTestDir(t), "routes.yaml")
			writeCLITestFile(t, path, tc.source)
			if _, err := Load(path); err == nil || err.Error() != tc.want {
				t.Fatalf("Load() error = %v, want %q", err, tc.want)
			}
		})
	}
}

func loadRuntimeFixture(t *testing.T, path string) *server.Config {
	t.Helper()
	source, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// Both fixtures use literal HTTP/WS IPs, so this needs no DNS, TLS discovery,
	// or writes to the production trusted-CA tree.
	generated, err := buildRuntimeConfig(source, os.Getuid(), os.Getgid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if validateErr := app.ValidateRuntimeConfig(generated); validateErr != nil {
		t.Fatal(validateErr)
	}
	data, err := json.Marshal(generated)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(cliTestDir(t), "runtime.json")
	writeCLITestFile(t, dest, string(data))
	runtime, err := server.LoadJSON(dest)
	if err != nil {
		t.Fatal(err)
	}
	return runtime
}

func assertFixtureHandler(t *testing.T, h *server.Handler, protocol string, port int, path string) {
	t.Helper()
	if h == nil {
		t.Fatalf("missing %s handler for port %d", protocol, port)
	}
	wantEndpoint := h.Hostname == "127.0.0.1" && h.Port == port && h.Path == path
	if !wantEndpoint || h.Protocol != protocol || !slices.Equal(h.IPv4Addresses, []string{"127.0.0.1"}) {
		t.Errorf("handler = %+v, want %s on 127.0.0.1:%d with path %q", h, protocol, port, path)
	}
}

func cliTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("testdata", ".scratch-"+rand.Text())
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func writeCLITestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertCLIError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want %q", err, want)
	}
}
