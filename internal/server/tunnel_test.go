package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	websocketRequest = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
	websocketAccept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
)

func TestWebSocketRemainsOpenPastHTTPDeadlinesAndClosesOnShutdown(t *testing.T) {
	t.Parallel()

	backendDone := make(chan error, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		backendDone <- exchangeWebSocketFrame(w)
	}))
	t.Cleanup(backend.Close)
	const setupTimeout = 100 * time.Millisecond
	addr, ok := backend.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("backend is not listening on TCP")
	}
	handler := &Handler{
		Protocol: "http", Hostname: addr.IP.String(), Port: addr.Port, Path: "/",
		IPv4Addresses: []string{addr.IP.String()},
	}
	routes, err := buildRouteProxies(&Config{Routes: []Route{{
		Path: "/", Handler: handler, WebsocketHandler: handler,
	}}}, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeRouteProxies(routes) })
	proxy := routes[0].websocketProxy
	transport, ok := proxy.Transport.(*http.Transport)
	if !ok {
		t.Fatal("proxy is not using an HTTP transport")
	}
	transport.ResponseHeaderTimeout = setupTimeout
	var access bytes.Buffer
	tunnels := &tunnelSet{}
	srv := newInboundServer("", accessLogMiddleware(proxy, log.New(&access, "", 0), tunnels))
	srv.ReadHeaderTimeout, srv.IdleTimeout = setupTimeout, setupTimeout
	dir := t.TempDir()
	certs, err := newCertReloader(filepath.Join(dir, "cert"), filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.GetCertificate}
	ln := testListener(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveEndpoints(ctx, []endpoint{{server: srv, scheme: "https"}}, []net.Listener{ln},
			tunnels, func() {}, localTestTimeout, testLogger())
	}()

	cert, err := certs.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	conn := tls.Client(testDial(t, ln.Addr().String()), &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: "localhost",
		RootCAs:    roots,
	})
	if _, writeErr := io.WriteString(conn, websocketRequest); writeErr != nil {
		t.Fatal(writeErr)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil || resp.StatusCode != http.StatusSwitchingProtocols ||
		resp.Header.Get("Sec-WebSocket-Accept") != websocketAccept {
		t.Fatalf("upgrade status=%d, accept=%q, close=%v", resp.StatusCode, resp.Header.Get("Sec-WebSocket-Accept"), err)
	}

	// Remain idle longer than every configured HTTP header/idle deadline.
	<-time.After(2 * setupTimeout)
	masked := []byte{0x81, 0x81, 1, 2, 3, 4, 'x' ^ 1}
	if _, err := conn.Write(masked); err != nil {
		t.Fatal(err)
	}
	var response [3]byte
	if _, err := io.ReadFull(reader, response[:]); err != nil || response != [3]byte{0x81, 0x01, 'x'} {
		t.Fatalf("websocket echo after idle: %v, %v", response, err)
	}

	cancel()
	if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("client tunnel not closed on shutdown: %v", err)
	}
	select {
	case err := <-backendDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(localTestTimeout):
		t.Fatal("upstream tunnel did not close")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(localTestTimeout):
		t.Fatal("supervisor did not finish")
	}
	if !strings.Contains(access.String(), " s=ws_start ") || !strings.Contains(access.String(), " c=101 ") {
		t.Fatalf("access log is missing websocket start or completion: %q", access.String())
	}
}

func exchangeWebSocketFrame(w http.ResponseWriter) error {
	return serveWebSocketEcho(w, localTestTimeout)
}

func serveWebSocketEcho(w http.ResponseWriter, timeout time.Duration) error {
	conn, buf, hijackErr := http.NewResponseController(w).Hijack()
	if hijackErr != nil {
		return hijackErr
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := io.WriteString(buf, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Accept: "+websocketAccept+"\r\n\r\n"); err != nil {
		return err
	}
	if err := buf.Flush(); err != nil {
		return err
	}
	for {
		var frame [7]byte
		if _, err := io.ReadFull(buf, frame[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if _, err := conn.Write([]byte{0x81, 0x01, frame[6] ^ frame[2]}); err != nil {
			return err
		}
	}
}

func TestTunnelSetRejectsLateRegistration(t *testing.T) {
	t.Parallel()

	tunnels := &tunnelSet{}
	if err := tunnels.shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	conn, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	if _, err := tunnels.track(conn); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("late hijack registration returned %v, want closed", err)
	}
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("late hijack connection wasn't closed: %v", err)
	}
}
