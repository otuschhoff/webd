//go:build integration

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"webd/internal/app"
)

const daemonChildEnv = "WEBD_INTEGRATION_CHILD"

func TestDaemonConfigAndReload(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	client := daemonTestClient(t, dir)
	initial := daemonTestRoute(t, "initial", "/v1")
	updated := daemonTestRoute(t, "updated", "/v2")
	redirect := Route{Path: "/app", Redirect: "https://example.test/landing"}
	config := filepath.Join(dir, "config.json")
	publishDaemonConfig(t, config, initial, redirect)

	child := startDaemonTestProcess(t, dir, "^TestDaemonIntegrationChild$")
	addr := child.waitForLog(t, "listening https on ")
	base := "https://" + addr
	t.Run("startup routing and forwarding", func(t *testing.T) {
		status, headers, _ := queryDaemon(t, client, base+"/app")
		assertDaemonRedirect(t, status, headers, redirect.Redirect)
		status, _, _ = queryDaemon(t, client, base+"/application")
		if status != http.StatusNotFound {
			t.Fatalf("non-segment match: status=%d, want 404", status)
		}
		assertDaemonUpstream(t, client, addr, upstreamExpectation{name: "initial", uri: "/v1/item%20name?from=client"})
	})
	t.Run("invalid reload preserves active routes", func(t *testing.T) {
		publishDaemonConfig(t, config, initial, updated)
		child.signal(t, syscall.SIGHUP)
		child.waitForLog(t, "proxy route reload failed:")
		status, headers, _ := queryDaemon(t, client, base+"/app")
		assertDaemonRedirect(t, status, headers, redirect.Redirect)
		assertDaemonUpstream(t, client, addr, upstreamExpectation{name: "initial", uri: "/v1/item%20name?from=client"})
	})
	t.Run("valid reload replaces active routes", func(t *testing.T) {
		publishDaemonConfig(t, config, updated)
		child.signal(t, syscall.SIGHUP)
		child.waitForLog(t, "proxy routes reloaded successfully:")
		assertDaemonUpstream(t, client, addr, upstreamExpectation{name: "updated", uri: "/v2/item%20name?from=client"})
		status, _, _ := queryDaemon(t, client, base+"/app")
		if status != http.StatusOK {
			t.Fatalf("removed redirect still active: status=%d, want 200", status)
		}
	})
	child.shutdown(t)
}

func TestDaemonIntegrationChild(t *testing.T) {
	if os.Getenv(daemonChildEnv) != "1" {
		t.Skip("only run as the integration subprocess")
	}
	runDaemonIntegrationChild(t)
}

func runDaemonIntegrationChild(t *testing.T) {
	t.Helper()
	ctx, stop := signal.NotifyContext(t.Context(), syscall.SIGTERM)
	defer stop()
	logger := log.New(os.Stderr, "", 0)
	opts := RunOptions{
		ConfigPath: "config.json", TLSCertPath: "tls.crt", TLSKeyPath: "tls.key",
		HTTPAddr: "127.0.0.1:0", HTTPSAddr: "127.0.0.1:0",
	}
	if err := Run(ctx, opts, &app.LoggerSet{Ops: logger, Error: logger, Access: logger}); err != nil {
		t.Fatal(err)
	}
}

type daemonTestProcess struct {
	process *os.Process
	logPath string
	done    chan struct{}
	err     error // Published by closing done.
}

func startDaemonTestProcess(t testing.TB, dir, childTest string) *daemonTestProcess {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	output, err := os.CreateTemp(dir, "daemon-*.log")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	//nolint:gosec // G204: re-exec the current test binary, not a user-selected command.
	cmd := exec.CommandContext(ctx, executable, "-test.run="+childTest, "-test.count=1")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), daemonChildEnv+"=1")
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(errors.Join(err, output.Close()))
	}

	child := &daemonTestProcess{process: cmd.Process, logPath: output.Name(), done: make(chan struct{})}
	go func() {
		child.err = cmd.Wait()
		close(child.done)
	}()
	t.Cleanup(func() {
		cancel()
		<-child.done
	})
	if err := output.Close(); err != nil {
		t.Fatal(err)
	}
	return child
}

func (child *daemonTestProcess) signal(t testing.TB, sig os.Signal) {
	t.Helper()
	if err := child.process.Signal(sig); err != nil {
		t.Fatalf("send %s: %v\n%s", sig, err, child.logs(t))
	}
}

func (child *daemonTestProcess) shutdown(t testing.TB) {
	t.Helper()
	child.signal(t, syscall.SIGTERM)
	select {
	case <-child.done:
		if child.err != nil {
			t.Fatalf("daemon shutdown: %v\n%s", child.err, child.logs(t))
		}
	case <-time.After(12 * time.Second):
		t.Fatalf("daemon did not shut down\n%s", child.logs(t))
	}
}

func (child *daemonTestProcess) logs(t testing.TB) string {
	t.Helper()
	data, err := os.ReadFile(child.logPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (child *daemonTestProcess) waitForLog(t testing.TB, prefix string) string {
	t.Helper()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		logs := child.logs(t)
		for raw := range strings.Lines(logs) {
			line, complete := strings.CutSuffix(raw, "\n")
			if suffix, ok := strings.CutPrefix(line, prefix); complete && ok {
				return suffix
			}
		}
		select {
		case <-poll.C:
		case <-timeout.C:
			t.Fatalf("timed out waiting for %q\n%s", prefix, logs)
		case <-child.done:
			t.Fatalf("daemon exited waiting for %q: %v\n%s", prefix, child.err, child.logs(t))
		}
	}
}

func daemonTestClient(t testing.TB, dir string) *http.Client {
	t.Helper()
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	certs, err := newCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := certs.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	writeDaemonTestFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Leaf.Raw}))
	writeDaemonTestFile(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost",
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{
		Transport: transport, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func daemonTestRoute(t *testing.T, name, path string) Route {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Test-Upstream-URI", r.URL.RequestURI())
		for _, header := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Prefix"} {
			for _, value := range r.Header.Values(header) {
				w.Header().Add(header, value)
			}
		}
		if _, err := io.WriteString(w, name); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(upstream.Close)
	addr, ok := upstream.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("upstream is not listening on TCP")
	}
	host := addr.IP.String()
	return Route{Path: "/app", Handler: &Handler{
		Protocol: "http", Hostname: host, Port: addr.Port, Path: path, IPv4Addresses: []string{host},
	}}
}

func publishDaemonConfig(t testing.TB, path string, routes ...Route) {
	t.Helper()
	data, err := json.Marshal(Config{Routes: routes})
	if err != nil {
		t.Fatal(err)
	}
	stage := path + ".next"
	writeDaemonTestFile(t, stage, data)
	if err := os.Rename(stage, path); err != nil {
		t.Fatal(err)
	}
}

func writeDaemonTestFile(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func queryDaemon(t *testing.T, client *http.Client, url string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-For", "192.0.2.1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(resp.Body)
	if err := errors.Join(readErr, resp.Body.Close()); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(body)
}

func assertDaemonRedirect(t *testing.T, status int, headers http.Header, want string) {
	t.Helper()
	if got := headers.Get("Location"); status != http.StatusMovedPermanently || got != want {
		t.Fatalf("exact match: status=%d location=%q, want 301 %q", status, got, want)
	}
}

type upstreamExpectation struct {
	name string
	uri  string
}

func assertDaemonUpstream(t *testing.T, client *http.Client, addr string, want upstreamExpectation) {
	t.Helper()
	status, headers, body := queryDaemon(t, client, "https://"+addr+"/app/item%20name?from=client")
	if status != http.StatusOK || body != want.name {
		t.Fatalf("upstream: status=%d body=%q, want 200 %q", status, body, want.name)
	}
	for header, want := range map[string]string{
		"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Host": addr,
		"X-Forwarded-Proto": "https", "X-Forwarded-Prefix": "/app",
		"X-Test-Upstream-URI": want.uri,
	} {
		if got := headers.Values(header); len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want exactly %q", header, got, want)
		}
	}
}
