package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"webd/internal/app"
)

const (
	defaultMaxIdleConns           = 256
	defaultMaxIdleConnsPerHost    = 64
	defaultMaxConnsPerHost        = 256
	defaultIdleConnTimeout        = 90 * time.Second
	upstreamDialTimeout           = 30 * time.Second
	upstreamDialKeepAlive         = 30 * time.Second
	upstreamTLSHandshakeTimeout   = 10 * time.Second
	upstreamHeaderTimeout         = 30 * time.Second
	upstreamExpectContinueTimeout = 1 * time.Second
)

func newRequestRouter(activeRoutes *atomic.Pointer[routeSet], errLog *log.Logger, httpsAddr string, allowedRedirectHost func(string) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleIncomingRequest(w, r, activeRoutes, errLog, httpsAddr, allowedRedirectHost)
	})
}

func handleIncomingRequest(w http.ResponseWriter, r *http.Request, activeRoutes *atomic.Pointer[routeSet], errLog *log.Logger, httpsAddr string, allowedRedirectHost func(string) bool) {
	if handleACMEChallengeRequest(w, r, errLog) {
		return
	}
	if handleHTTPToHTTPSRedirectRequest(w, r, httpsAddr, allowedRedirectHost) {
		return
	}

	routesNow := activeRoutes.Load()
	if handleRouteRequest(w, r, routesNow.matcher, errLog) {
		return
	}

	handleNotFoundRequest(w)
}

func handleACMEChallengeRequest(w http.ResponseWriter, r *http.Request, errLog *log.Logger) bool {
	if !strings.HasPrefix(r.URL.Path, acmeChallengeURLPrefix) {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return true
	}

	token := strings.TrimPrefix(r.URL.Path, acmeChallengeURLPrefix)
	if token == "" || strings.Contains(token, "/") || strings.Contains(token, "\\") || strings.Contains(token, "..") {
		http.NotFound(w, r)
		return true
	}

	path := filepath.Join(acmeChallengeJailDir, filepath.Base(token))
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return true
		}
		errLog.Printf("acme_challenge_read_failed path=%q err=%v", path, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return true
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return true
	}
	_, _ = w.Write(b)
	return true
}

func handleHTTPToHTTPSRedirectRequest(w http.ResponseWriter, r *http.Request, httpsAddr string, allowedRedirectHost func(string) bool) bool {
	if r.TLS != nil {
		return false
	}
	hostname, reqPort := splitRequestHostPort(r.Host)
	if !isValidRedirectHostname(hostname) {
		writeRejection(w, http.StatusBadRequest, badRequestBody)
		return true
	}
	if allowedRedirectHost == nil || !allowedRedirectHost(hostname) {
		writeRejection(w, http.StatusMisdirectedRequest, misdirectedRequestBody)
		return true
	}
	httpsURL := buildEquivalentHTTPSURL(r, hostname, reqPort, httpsAddr)
	w.Header().Set("Vary", "Host")
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, httpsURL, http.StatusMovedPermanently)
	return true
}

func isValidRedirectHostname(hostname string) bool {
	if hostname == "" {
		return false
	}
	for i := 0; i < len(hostname); i++ {
		c := hostname[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
		switch c {
		case '/', '\\', '@', '?', '#':
			return false
		}
	}
	return true
}

func buildEquivalentHTTPSURL(r *http.Request, hostname, reqPort, httpsAddr string) string {
	httpsPort := parseListenPort(httpsAddr)
	if httpsPort == "" {
		httpsPort = reqPort
	}

	host := hostname
	if httpsPort != "" && httpsPort != "443" {
		host = net.JoinHostPort(hostname, httpsPort)
	}

	return (&url.URL{
		Scheme:   "https",
		Host:     host,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}).String()
}

func splitRequestHostPort(host string) (string, string) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", ""
	}

	parsedHost, parsedPort, err := net.SplitHostPort(host)
	if err == nil {
		return parsedHost, parsedPort
	}

	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return strings.Trim(host, "[]"), ""
	}

	return host, ""
}

func parseListenPort(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return ""
	}

	if strings.HasPrefix(trimmed, ":") {
		return strings.TrimPrefix(trimmed, ":")
	}

	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		_ = host
		return port
	}

	return ""
}

func handleRouteRequest(w http.ResponseWriter, r *http.Request, matcher *routeTrieNode, errLog *log.Logger) bool {
	if hasPathTraversalSegment(r.URL.Path, r.URL.RawPath) {
		writeRejection(w, http.StatusBadRequest, badRequestBody)
		return true
	}
	if canonical := canonicalizeRequestPath(r.URL.Path); canonical != r.URL.Path {
		r.URL.Path = canonical
		r.URL.RawPath = ""
	}
	route := matcher.match(r.URL.Path)
	if route == nil {
		return false
	}
	return handleMatchedRouteRequest(w, r, *route, errLog)
}

func canonicalizeRequestPath(p string) string {
	if p == "" {
		return "/"
	}
	if isCanonicalRequestPath(p) {
		return p
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	cleaned := path.Clean(p)
	if cleaned != "/" && strings.HasSuffix(p, "/") {
		cleaned += "/"
	}
	return cleaned
}

func isCanonicalRequestPath(p string) bool {
	if p[0] != '/' {
		return false
	}
	for i := 1; i < len(p); i++ {
		if p[i] == '/' && p[i-1] == '/' {
			return false
		}
		if p[i] == '.' && p[i-1] == '/' {
			if i+1 == len(p) || p[i+1] == '/' || (p[i+1] == '.' && (i+2 == len(p) || p[i+2] == '/')) {
				return false
			}
		}
	}
	return true
}

func hasPathTraversalSegment(decodedPath, rawPath string) bool {
	if pathContainsParentSegment(decodedPath) {
		return true
	}
	if rawPath == "" {
		return false
	}
	for part := range strings.FieldsFuncSeq(rawPath, isPathSeparator) {
		if part == ".." {
			return true
		}
		unescaped, err := url.PathUnescape(part)
		if err != nil {
			return true
		}
		if pathContainsParentSegment(unescaped) {
			return true
		}
	}
	return false
}

func pathContainsParentSegment(p string) bool {
	for part := range strings.FieldsFuncSeq(p, isPathSeparator) {
		if part == ".." {
			return true
		}
	}
	return false
}

func isPathSeparator(r rune) bool {
	return r == '/' || r == '\\'
}

func handleMatchedRouteRequest(w http.ResponseWriter, r *http.Request, route routeProxy, errLog *log.Logger) bool {
	if len(route.allowedIPv4Ranges) > 0 {
		clientIP := handleRequestRemoteIP(r)
		if !isClientIPv4Allowed(clientIP, route.allowedIPv4Ranges) {
			handleForbiddenRequest(w, r, route.prefix, clientIP, errLog)
			return true
		}
	}
	if route.redirectTarget != "" {
		handleRedirectRequest(w, r, route.redirectTarget)
		return true
	}
	if route.localHandler != nil {
		handleLocalFileRequest(w, r, route.localHandler)
		return true
	}
	if route.proxy == nil {
		handleNotFoundRequest(w)
		return true
	}
	if route.websocketProxy != nil && isWebSocketUpgrade(r) {
		handleProxyRequest(w, r, route.websocketProxy)
		return true
	}
	handleProxyRequest(w, r, route.proxy)
	return true
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		hasHeaderToken(r.Header.Get("Connection"), "upgrade")
}

func hasHeaderToken(headerValue, token string) bool {
	for part := range strings.SplitSeq(headerValue, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func handleForbiddenRequest(w http.ResponseWriter, r *http.Request, routePrefix, clientIP string, errLog *log.Logger) {
	writeRejection(w, http.StatusForbidden, forbiddenBody)
	errLog.Printf("access_denied path=%q route_prefix=%q client_ip=%q reason=client_ip_not_allowed", r.URL.Path, routePrefix, clientIP)
}

func handleRedirectRequest(w http.ResponseWriter, r *http.Request, target string) {
	http.Redirect(w, r, target, http.StatusMovedPermanently)
}

func handleProxyRequest(w http.ResponseWriter, r *http.Request, proxy http.Handler) {
	proxy.ServeHTTP(w, r)
}

func handleLocalFileRequest(w http.ResponseWriter, r *http.Request, localHandler http.Handler) {
	localHandler.ServeHTTP(w, r)
}

func handleNotFoundRequest(w http.ResponseWriter) {
	writeRejection(w, http.StatusNotFound, notFoundBody)
}

// ResponseWriter.Write must not modify or retain the supplied bytes.
//
//nolint:gochecknoglobals // Reuse the fixed bodies without per-request allocation.
var (
	badRequestBody         = []byte("Bad Request\n")
	forbiddenBody          = []byte("Forbidden\n")
	notFoundBody           = []byte("404 page not found\n")
	misdirectedRequestBody = []byte("Misdirected Request\n")
)

func writeRejection(w http.ResponseWriter, status int, body []byte) {
	h := w.Header()
	// Match http.Error: discard a stale length but preserve Content-Encoding.
	h.Del("Content-Length")
	// One allocation per response; appending to either value cannot overwrite the other.
	values := [2]string{"text/plain; charset=utf-8", "nosniff"}
	h["Content-Type"] = values[:1:1]
	h["X-Content-Type-Options"] = values[1:]
	w.WriteHeader(status)
	_, _ = w.Write(body) // Like http.Error, the response is already committed.
}

func handleProxyTransport(handler Handler, forceAttemptHTTP2 bool) (http.RoundTripper, error) {
	base := &http.Transport{}
	if defaultTransport, ok := http.DefaultTransport.(*http.Transport); ok {
		base = defaultTransport.Clone()
	}
	base.DisableKeepAlives = false
	base.MaxIdleConns = defaultMaxIdleConns
	base.MaxIdleConnsPerHost = defaultMaxIdleConnsPerHost
	base.IdleConnTimeout = defaultIdleConnTimeout
	base.MaxConnsPerHost = defaultMaxConnsPerHost
	base.ForceAttemptHTTP2 = forceAttemptHTTP2
	base.TLSHandshakeTimeout = upstreamTLSHandshakeTimeout
	base.ResponseHeaderTimeout = upstreamHeaderTimeout
	base.ExpectContinueTimeout = upstreamExpectContinueTimeout
	base.DialContext = newUpstreamDialContext(handler)

	if usesTLSHandler(handler.Protocol) {
		if err := configureUpstreamTLS(base, handler); err != nil {
			return nil, err
		}
	}
	return base, nil
}

func newUpstreamDialContext(handler Handler) func(context.Context, string, string) (net.Conn, error) {
	addresses := append([]string(nil), handler.IPv4Addresses...)
	port := strconv.Itoa(handler.Port)
	dialer := &net.Dialer{KeepAlive: upstreamDialKeepAlive}
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		conn, err := dialHandler(ctx, dialer.DialContext, network, addresses, port)
		if err != nil {
			return nil, fmt.Errorf("dial handler %s:%s: %w", handler.Hostname, port, err)
		}
		if tcpConn, ok := conn.(*net.TCPConn); ok && handler.AbortiveClose {
			_ = tcpConn.SetLinger(0)
		}
		return conn, nil
	}
}

func configureUpstreamTLS(transport *http.Transport, handler Handler) error {
	cfg := &tls.Config{}
	if transport.TLSClientConfig != nil {
		cfg = transport.TLSClientConfig.Clone()
	}
	transport.TLSClientConfig = cfg
	if handler.Hostname != "" {
		cfg.ServerName = handler.Hostname
	}
	trust := handler.TrustedCA
	if trust == nil {
		return nil
	}
	if !trust.PinCert {
		pool, err := loadTrustedCertPool(trust.File)
		if err != nil {
			return fmt.Errorf("load trusted_ca %q from %s: %w", trust.Name, trust.File, err)
		}
		cfg.RootCAs = pool
		return nil
	}
	pinnedCerts, err := loadPinnedCerts(trust.File)
	if err != nil {
		return fmt.Errorf("load pinned cert %q from %s: %w", trust.Name, trust.File, err)
	}
	cfg.InsecureSkipVerify = true
	hostname := handler.Hostname
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		return verifyPinnedPeer(state.PeerCertificates, hostname, pinnedCerts)
	}
	return nil
}

func verifyPinnedPeer(certs []*x509.Certificate, hostname string, pinnedCerts []*x509.Certificate) error {
	if len(certs) == 0 {
		return fmt.Errorf("no peer certificates presented")
	}
	leafCert := certs[0]
	now := time.Now()
	if now.Before(leafCert.NotBefore) || now.After(leafCert.NotAfter) {
		return fmt.Errorf("peer certificate is not valid at current time")
	}
	if hostname != "" {
		if err := app.VerifyCertificateHostname(leafCert, hostname); err != nil {
			return fmt.Errorf("peer certificate hostname mismatch: %w", err)
		}
	}
	for _, pinned := range pinnedCerts {
		if bytes.Equal(pinned.Raw, leafCert.Raw) {
			return nil
		}
	}
	return fmt.Errorf("peer leaf certificate does not match pinned certificate")
}

func dialHandler(
	ctx context.Context,
	dial func(context.Context, string, string) (net.Conn, error),
	network string,
	addresses []string,
	port string,
) (net.Conn, error) {
	if len(addresses) == 0 {
		return nil, errors.New("no handler ipv4 addresses configured")
	}
	ctx, cancel := context.WithTimeout(ctx, upstreamDialTimeout)
	defer cancel()
	var firstErr error
	attempts := 0
	for _, ip := range addresses {
		if ctx.Err() != nil {
			break
		}
		attempts++
		conn, err := dial(ctx, network, net.JoinHostPort(ip, port))
		if err == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, fmt.Errorf("failed after %d attempts (first %s): %w", attempts, addresses[0], errors.Join(firstErr, ctx.Err()))
}

func loadPinnedCerts(certPath string) ([]*x509.Certificate, error) {
	pemBytes, err := os.ReadFile(certPath) //nolint:gosec // Operator-configured staged certificate path.
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", certPath, err)
	}
	certs, err := app.ParseCertificatesFromPEM(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate from %s: %w", certPath, err)
	}
	return certs, nil
}

func stripForwardingHeaders(header http.Header) {
	const forwardedPrefixKey = "X-Forwarded-"
	for key := range header {
		isForwarded := len(key) >= len(forwardedPrefixKey) &&
			strings.EqualFold(key[:len(forwardedPrefixKey)], forwardedPrefixKey)
		if isForwarded || strings.EqualFold(key, "Forwarded") || strings.EqualFold(key, "X-Real-IP") {
			delete(header, key)
		}
	}
}

func handleProxyForwardedHeaders(req *http.Request, forwardedPrefix string) {
	stripForwardingHeaders(req.Header)
	stripForwardingHeaders(req.Trailer)
	clientAddr := handleRequestRemoteIP(req)
	proto := handleRequestScheme(req)
	port := handleRequestPort(req, proto)
	host := req.Host

	// Each header owns its element and cannot append into its neighbor.
	values := [7]string{clientAddr, host, proto, port, forwardedPrefix, "", clientAddr}
	req.Header["X-Real-Ip"] = values[0:1:1]
	req.Header["X-Forwarded-Host"] = values[1:2:2]
	req.Header["X-Forwarded-Proto"] = values[2:3:3]
	req.Header["X-Forwarded-Port"] = values[3:4:4]
	if forwardedPrefix != "" {
		req.Header["X-Forwarded-Prefix"] = values[4:5:5]
	}
	req.Header["X-Forwarded-For"] = values[6:7:7]

	var b strings.Builder
	b.Grow(len(clientAddr) + len(host) + len(proto) + 48)
	b.WriteString("for=")
	appendForwardedForValue(&b, clientAddr)
	b.WriteString(";host=")
	appendQuotedHeaderValue(&b, host)
	b.WriteString(";proto=")
	b.WriteString(proto)
	values[5] = b.String()
	req.Header["Forwarded"] = values[5:6:6]
}

func appendForwardedForValue(b *strings.Builder, ip string) {
	if strings.Contains(ip, ":") {
		b.WriteString("\"[")
		b.WriteString(ip)
		b.WriteString("]\"")
		return
	}
	b.WriteByte('"')
	b.WriteString(ip)
	b.WriteByte('"')
}

func appendQuotedHeaderValue(b *strings.Builder, value string) {
	b.WriteByte('"')
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\', '"':
			b.WriteByte('\\')
		}
		b.WriteByte(value[i])
	}
	b.WriteByte('"')
}

func handleRequestRemoteIP(req *http.Request) string {
	return remoteAddrHost(req.RemoteAddr)
}

func handleRequestScheme(req *http.Request) string {
	if req.TLS != nil {
		return "https"
	}
	return "http"
}

func handleRequestPort(req *http.Request, proto string) string {
	if _, port, err := net.SplitHostPort(req.Host); err == nil && port != "" {
		return port
	}

	switch proto {
	case "https":
		return "443"
	default:
		return "80"
	}
}
