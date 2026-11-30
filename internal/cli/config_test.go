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
		wantPaths := []string{"/", "/", "/legacy/", "/legacy/", "/legacy"}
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
		wantRanges := []server.IPv4Range{{Start: 0xc0000200, End: 0xc00002ff}} // 192.0.2.0/24
		for _, i := range []int{2, 3} {
			if got := cfg.Routes[i].AllowedIPv4Ranges; !slices.Equal(got, wantRanges) {
				t.Errorf("route %d allow-list = %+v, want %+v", i, got, wantRanges)
			}
		}
	})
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
