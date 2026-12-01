//go:build integration

package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strings"
	"syscall"
	"testing"
	"time"
)

type daemonMemory struct {
	heap, rss uint64
}

// Use -benchtime=1x -count=N: each sample needs a fresh daemon.
func BenchmarkDaemonIdleWebSockets(b *testing.B) {
	for _, count := range []int{64, 256, 512} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			if b.N != 1 {
				b.Skip("use -benchtime=1x")
			}
			before, idle := measureDaemonWebSockets(b, count)
			b.ReportMetric(0, "ns/op")
			b.ReportMetric(float64(before.heap), "baseline-heap-B")
			b.ReportMetric(float64(before.rss), "baseline-rss-B")
			b.ReportMetric((float64(idle.heap)-float64(before.heap))/float64(count), "live-heap-B/tunnel")
			b.ReportMetric((float64(idle.rss)-float64(before.rss))/float64(count), "rss-B/tunnel")
		})
	}
}

func TestDaemonWebSocketMemorySampling(t *testing.T) {
	t.Parallel()
	before, idle := measureDaemonWebSockets(t, 4)
	if before.heap == 0 || before.rss == 0 || idle.heap == 0 || idle.rss == 0 {
		t.Fatalf("invalid daemon memory samples: baseline=%+v idle=%+v", before, idle)
	}
}

func measureDaemonWebSockets(t testing.TB, count int) (daemonMemory, daemonMemory) {
	t.Helper()
	upstreamDone := make(chan error, count)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamDone <- serveWebSocketEcho(w, 45*time.Second)
	}))
	t.Cleanup(upstream.Close)
	addr, ok := upstream.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("upstream is not listening on TCP")
	}
	host := addr.IP.String()
	handler := &Handler{Protocol: "http", Hostname: host, Port: addr.Port, IPv4Addresses: []string{host}}
	dir := t.TempDir()
	client := daemonTestClient(t, dir)
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("daemon client is not using an HTTP transport")
	}
	publishDaemonConfig(t, filepath.Join(dir, "config.json"), Route{
		Path: "/", Handler: handler, WebsocketHandler: handler,
	})
	child := startDaemonTestProcess(t, dir, "^TestDaemonMemoryChild$")
	front := child.waitForLog(t, "listening https on ")
	before := sampleDaemonMemory(t, child, 1)

	peers := make([]daemonWebSocketPeer, 0, count)
	for range count {
		peer := openDaemonWebSocket(t, front, transport.TLSClientConfig)
		peer.exchange(t) // A round trip ensures both proxy copy loops are running.
		peers = append(peers, peer)
	}
	idle := sampleDaemonMemory(t, child, 2)
	for _, peer := range peers {
		peer.exchange(t)
	}
	child.shutdown(t)
	timeout := time.NewTimer(localTestTimeout)
	defer timeout.Stop()
	for range count {
		select {
		case err := <-upstreamDone:
			if err != nil {
				t.Fatalf("upstream echo: %v", err)
			}
		case <-timeout.C:
			t.Fatal("upstream WebSocket peers did not shut down")
		}
	}
	return before, idle
}

type daemonWebSocketPeer struct {
	conn   *tls.Conn
	reader *bufio.Reader
}

func openDaemonWebSocket(t testing.TB, addr string, tlsConfig *tls.Config) daemonWebSocketPeer {
	t.Helper()
	conn, dialErr := tls.DialWithDialer(&net.Dialer{Timeout: localTestTimeout}, "tcp", addr, tlsConfig)
	if dialErr != nil {
		t.Fatal(dialErr)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(localTestTimeout)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, websocketRequest); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	resp, readErr := http.ReadResponse(reader, nil)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != websocketAccept {
		t.Fatalf("unexpected WebSocket handshake: %s", resp.Status)
	}
	return daemonWebSocketPeer{conn: conn, reader: reader}
}

func (peer daemonWebSocketPeer) exchange(t testing.TB) {
	t.Helper()
	if err := peer.conn.SetDeadline(time.Now().Add(localTestTimeout)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.conn.Write([]byte{0x81, 0x81, 1, 2, 3, 4, 'x' ^ 1}); err != nil {
		t.Fatal(err)
	}
	var echo [3]byte
	if _, err := io.ReadFull(peer.reader, echo[:]); err != nil || echo != [3]byte{0x81, 1, 'x'} {
		t.Fatalf("WebSocket echo = %v, %v", echo, err)
	}
}

func sampleDaemonMemory(t testing.TB, child *daemonTestProcess, sequence int) daemonMemory {
	t.Helper()
	child.signal(t, syscall.SIGUSR1)
	line := child.waitForLog(t, fmt.Sprintf("daemon memory %d: ", sequence))
	var sample daemonMemory
	if _, err := fmt.Sscanf(line, "%d %d", &sample.heap, &sample.rss); err != nil {
		t.Fatalf("parse daemon memory sample %q: %v", line, err)
	}
	return sample
}

func TestDaemonMemoryChild(t *testing.T) {
	if os.Getenv(daemonChildEnv) != "1" {
		t.Skip("only run as the benchmark subprocess")
	}
	var profiles string
	if root := os.Getenv("WEBD_BENCH_HEAP_DIR"); root != "" {
		dir, err := os.MkdirTemp(root, "webd-daemon-")
		if err != nil {
			t.Fatal(err)
		}
		profiles = dir
		t.Logf("daemon heap profiles: %s", dir)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGUSR1)
	defer signal.Stop(signals)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	defer func() {
		cancel()
		<-done
	}()
	logger := log.New(os.Stderr, "", 0)
	go func() {
		defer close(done)
		for sequence := 1; ; sequence++ {
			select {
			case <-ctx.Done():
				return
			case <-signals:
				runtime.GC()
				var stats runtime.MemStats
				runtime.ReadMemStats(&stats)
				rss, err := daemonRSSBytes()
				if err == nil && profiles != "" {
					err = writeDaemonHeapProfile(profiles, sequence)
				}
				if err != nil {
					logger.Printf("daemon memory %d: error: %v", sequence, err)
					return
				}
				logger.Printf("daemon memory %d: %d %d", sequence, stats.HeapAlloc, rss)
			}
		}
	}()
	runDaemonIntegrationChild(t)
}

func writeDaemonHeapProfile(dir string, sequence int) error {
	path := filepath.Join(dir, fmt.Sprintf("heap-%d.pb.gz", sequence))
	//nolint:gosec // G304: the benchmark writes a numbered file inside its private MkdirTemp directory.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create daemon heap profile: %w", err)
	}
	if err := errors.Join(pprof.WriteHeapProfile(file), file.Close()); err != nil {
		return fmt.Errorf("write daemon heap profile: %w", err)
	}
	return nil
}

func daemonRSSBytes() (uint64, error) {
	data, err := os.ReadFile("/proc/self/smaps_rollup")
	if err != nil {
		return 0, fmt.Errorf("read daemon RSS: %w", err)
	}
	for line := range strings.Lines(string(data)) {
		if value, ok := strings.CutPrefix(line, "Rss:"); ok {
			var kib uint64
			var unit string
			if _, err := fmt.Sscan(value, &kib, &unit); err != nil {
				return 0, fmt.Errorf("parse daemon RSS %q: %w", value, err)
			}
			if unit != "kB" || kib == 0 {
				return 0, fmt.Errorf("invalid daemon RSS %q", value)
			}
			return kib * 1024, nil
		}
	}
	return 0, errors.New("missing Rss field in /proc/self/smaps_rollup")
}
