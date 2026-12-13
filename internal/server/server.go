package server

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/x509"
	"fmt"
	"html"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"webd/internal/app"
)

type routeProxy struct {
	prefix            string
	redirectTarget    string
	proxy             *httputil.ReverseProxy
	websocketProxy    *httputil.ReverseProxy
	localHandler      http.Handler
	allowedIPv4Ranges []IPv4Range
}

type routeSet struct {
	routes  []routeProxy
	matcher *routeTrieNode
}

type routeTrieNode struct {
	redirect *routeProxy
	handler  *routeProxy
	children map[byte]*routeTrieNode
}

const (
	acmeChallengeURLPrefix = "/.well-known/acme-challenge/"
	acmeChallengeJailDir   = "/acme-challenge"
)

var reverseProxyBufferPool = &byteSlicePool{pool: sync.Pool{}}

const proxyBufferSize = 32 * 1024

type byteSlicePool struct {
	pool sync.Pool
}

type errorLogLimiter struct {
	windowSec  atomic.Int64
	suppressed atomic.Uint64
}

func (p *byteSlicePool) Get() []byte {
	if buf, ok := p.pool.Get().(*[proxyBufferSize]byte); ok {
		return buf[:]
	}
	return make([]byte, proxyBufferSize)
}

func (p *byteSlicePool) Put(b []byte) {
	if cap(b) != proxyBufferSize {
		return
	}
	// Boxing the slice header allocates; a pointer to the same array does not.
	p.pool.Put((*[proxyBufferSize]byte)(b[:proxyBufferSize]))
}

func (l *errorLogLimiter) shouldLog(now time.Time) (bool, uint64) {
	return l.shouldLogUnix(now.Unix())
}

func (l *errorLogLimiter) shouldLogUnix(sec int64) (bool, uint64) {
	prev := l.windowSec.Load()
	if prev == sec {
		l.suppressed.Add(1)
		return false, 0
	}
	if l.windowSec.CompareAndSwap(prev, sec) {
		return true, l.suppressed.Swap(0)
	}
	l.suppressed.Add(1)
	return false, 0
}

func closeRouteProxies(routes []routeProxy) {
	seen := make(map[*http.Transport]struct{})
	for _, route := range routes {
		closeProxyTransport(route.proxy, seen)
		closeProxyTransport(route.websocketProxy, seen)
	}
}

func closeProxyTransport(proxy *httputil.ReverseProxy, seen map[*http.Transport]struct{}) {
	if proxy == nil || proxy.Transport == nil {
		return
	}
	if t, ok := proxy.Transport.(*http.Transport); ok {
		if _, exists := seen[t]; exists {
			return
		}
		seen[t] = struct{}{}
		t.CloseIdleConnections()
		return
	}
	if closer, ok := proxy.Transport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func buildRouteProxies(cfg *Config, errLog *log.Logger) ([]routeProxy, error) {
	routes := make([]routeProxy, 0, len(cfg.Routes))
	builder := routeProxyBuilder{transports: make(map[string]http.RoundTripper), errLog: errLog}

	for _, r := range cfg.Routes {
		var err error
		routes, err = builder.appendRoute(routes, &r)
		if err != nil {
			return nil, err
		}
	}

	slices.SortFunc(routes, func(a, b routeProxy) int {
		return cmp.Compare(len(b.prefix), len(a.prefix))
	})
	return routes, nil
}

type routeProxyBuilder struct {
	transports map[string]http.RoundTripper
	errLog     *log.Logger
}

func (b routeProxyBuilder) appendRoute(routes []routeProxy, r *Route) ([]routeProxy, error) {
	entry := routeProxy{
		prefix:            normalizeRoutePrefix(r.Path),
		allowedIPv4Ranges: normalizeIPv4Ranges(r.AllowedIPv4Ranges),
	}
	redirect := strings.TrimSpace(r.Redirect)
	if redirect != "" {
		redirectEntry := entry
		redirectEntry.redirectTarget = redirect
		routes = append(routes, redirectEntry)
	}

	if r.Handler == nil {
		if redirect == "" {
			return nil, fmt.Errorf("route for path %q has no handler", entry.prefix)
		}
		return routes, nil
	}
	handler := *r.Handler
	if strings.EqualFold(strings.TrimSpace(handler.Protocol), "file") {
		local, err := newLocalFileHandler(entry.prefix, handler.Path, r.Browse)
		if err != nil {
			return nil, fmt.Errorf("configure local file handler for path %q: %w", entry.prefix, err)
		}
		entry.localHandler = local
		return append(routes, entry), nil
	}

	if err := b.buildUpstreamProxies(&entry, handler, r); err != nil {
		return nil, err
	}
	return append(routes, entry), nil
}

func (b routeProxyBuilder) buildUpstreamProxies(entry *routeProxy, handler Handler, r *Route) error {
	rewrites, err := compileProxyRewrites(entry.prefix, r)
	if err != nil {
		return err
	}

	entry.proxy, err = b.newReverseProxy(handler, rewrites, false)
	if err != nil {
		return fmt.Errorf("configure transport for path %q: %w", entry.prefix, err)
	}
	if r.WebsocketHandler != nil {
		entry.websocketProxy, err = b.newReverseProxy(*r.WebsocketHandler, rewrites, true)
		if err != nil {
			return fmt.Errorf("configure websocket transport for path %q: %w", entry.prefix, err)
		}
	}
	return nil
}

type proxyRewrites struct {
	prefix      string
	host        string
	location    *regexp.Regexp
	replacement string
	baseHref    bool
}

func compileProxyRewrites(prefix string, r *Route) (proxyRewrites, error) {
	rewrites := proxyRewrites{
		prefix: prefix,
		host:   r.RewriteHost,
	}
	if r.RewriteLocation != nil {
		compiled, err := regexp.Compile(normalizeRegexPattern(r.RewriteLocation.Match))
		if err != nil {
			return proxyRewrites{}, fmt.Errorf("compile rewrite_location.match for path %q: %w", prefix, err)
		}
		rewrites.location = compiled
		rewrites.replacement = r.RewriteLocation.Replace
	}
	// Rewriting HTML buffers the response body, so it remains opt-in.
	rewrites.baseHref = r.RewriteBaseHref != nil && *r.RewriteBaseHref
	return rewrites, nil
}

func (b routeProxyBuilder) newReverseProxy(handler Handler, rewrites proxyRewrites, websocket bool) (*httputil.ReverseProxy, error) {
	target := handlerURL(handler)
	proxy := &httputil.ReverseProxy{BufferPool: reverseProxyBufferPool}
	configureRouteProxyRewrite(proxy, target, rewrites.prefix, rewrites.host)
	configureLocationHeaderRewrite(
		proxy,
		rewrites.location,
		rewrites.replacement,
		rewrites.baseHref,
		rewrites.prefix,
		target.Path,
		target.Host,
	)
	transport, err := getOrCreateRouteTransport(b.transports, handler, !websocket)
	if err != nil {
		return nil, err
	}
	proxy.Transport = transport
	event := "proxy_error"
	if websocket {
		event = "websocket_proxy_error"
	}
	proxy.ErrorHandler = newProxyErrorHandler(b.errLog, event, target.String())
	return proxy, nil
}

func newProxyErrorHandler(errLog *log.Logger, event, target string) func(http.ResponseWriter, *http.Request, error) {
	limiter := &errorLogLimiter{}
	return func(w http.ResponseWriter, req *http.Request, err error) {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		logNow, suppressed := limiter.shouldLog(time.Now())
		if !logNow {
			return
		}
		if suppressed > 0 {
			errLog.Printf("%s handler=%q path=%q err=%v suppressed=%d", event, target, req.URL.Path, err, suppressed)
			return
		}
		errLog.Printf("%s handler=%q path=%q err=%v", event, target, req.URL.Path, err)
	}
}

func newRouteSet(routes []routeProxy) *routeSet {
	return &routeSet{routes: routes, matcher: buildRouteTrie(routes)}
}

func buildRouteTrie(routes []routeProxy) *routeTrieNode {
	root := &routeTrieNode{children: make(map[byte]*routeTrieNode)}
	for i := range routes {
		prefix := normalizeRoutePrefix(routes[i].prefix)
		node := root
		for j := 0; j < len(prefix); j++ {
			ch := prefix[j]
			next := node.children[ch]
			if next == nil {
				next = &routeTrieNode{children: make(map[byte]*routeTrieNode)}
				node.children[ch] = next
			}
			node = next
		}
		route := &routes[i]
		if route.redirectTarget != "" {
			node.redirect = route
		} else {
			node.handler = route
		}
	}
	return root
}

func (t *routeTrieNode) match(path string) *routeProxy {
	if t == nil {
		return nil
	}

	normalizedPath := normalizeRoutePrefix(canonicalizeRequestPath(path))
	node := t
	matched := (*routeProxy)(nil)
	for i := 0; i < len(normalizedPath); i++ {
		next := node.children[normalizedPath[i]]
		if next == nil {
			break
		}
		node = next
		if node.handler == nil && node.redirect == nil {
			continue
		}
		exact := i+1 == len(normalizedPath)
		if exact || i == 0 || normalizedPath[i+1] == '/' {
			matched = node.target(exact)
		}
	}
	return matched
}

func (t *routeTrieNode) target(exact bool) *routeProxy {
	if t.redirect != nil && (exact || t.handler == nil) {
		return t.redirect
	}
	return t.handler
}

func getOrCreateRouteTransport(cache map[string]http.RoundTripper, handler Handler, forceAttemptHTTP2 bool) (http.RoundTripper, error) {
	key := transportCacheKey(handler, forceAttemptHTTP2)
	if t, ok := cache[key]; ok {
		return t, nil
	}
	t, err := handleProxyTransport(handler, forceAttemptHTTP2)
	if err != nil {
		return nil, err
	}
	cache[key] = t
	return t, nil
}

func transportCacheKey(handler Handler, forceAttemptHTTP2 bool) string {
	protocol := strings.ToLower(strings.TrimSpace(handler.Protocol))
	var b strings.Builder
	b.WriteString(protocol)
	b.WriteByte('|')
	b.WriteString(handler.Hostname)
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(handler.Port))
	b.WriteByte('|')
	for i, ip := range handler.IPv4Addresses {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(ip)
	}
	b.WriteByte('|')
	if handler.TrustedCA == nil {
		b.WriteString("none")
	} else {
		b.WriteString(handler.TrustedCA.Name)
		b.WriteByte(':')
		b.WriteString(handler.TrustedCA.File)
		if handler.TrustedCA.PinCert {
			b.WriteString(":pin")
		} else {
			b.WriteString(":ca")
		}
	}
	b.WriteByte('|')
	if handler.AbortiveClose {
		b.WriteString("rst")
	} else {
		b.WriteString("fin")
	}
	b.WriteByte('|')
	if forceAttemptHTTP2 {
		b.WriteByte('2')
	} else {
		b.WriteByte('1')
	}
	return b.String()
}

func isClientIPv4Allowed(rawIP string, ranges []IPv4Range) bool {
	if len(ranges) == 0 {
		return false
	}
	parsed := net.ParseIP(strings.TrimSpace(rawIP))
	if parsed == nil {
		return false
	}
	v4 := parsed.To4()
	if v4 == nil {
		return false
	}
	n := uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])

	// ranges are normalized to sorted non-overlapping intervals.
	lo, hi := 0, len(ranges)-1
	for lo <= hi {
		mid := lo + (hi-lo)/2
		r := ranges[mid]
		if n < r.Start {
			hi = mid - 1
			continue
		}
		if n > r.End {
			lo = mid + 1
			continue
		}
		return true
	}
	return false
}

func normalizeIPv4Ranges(in []IPv4Range) []IPv4Range {
	if len(in) == 0 {
		return nil
	}
	out := append([]IPv4Range(nil), in...)
	slices.SortFunc(out, func(a, b IPv4Range) int {
		if c := cmp.Compare(a.Start, b.Start); c != 0 {
			return c
		}
		return cmp.Compare(a.End, b.End)
	})

	merged := out[:1]
	for i := 1; i < len(out); i++ {
		cur := out[i]
		last := &merged[len(merged)-1]
		if uint64(cur.Start) <= uint64(last.End)+1 {
			if cur.End > last.End {
				last.End = cur.End
			}
			continue
		}
		merged = append(merged, cur)
	}
	return merged
}

func handlerURL(handler Handler) *url.URL {
	host := net.JoinHostPort(handler.Hostname, strconv.Itoa(handler.Port))
	return &url.URL{
		Scheme:   proxyScheme(handler.Protocol),
		Host:     host,
		Path:     handler.Path,
		RawQuery: handler.RawQuery,
	}
}

func formatHandler(handler Handler) string {
	host := net.JoinHostPort(handler.Hostname, strconv.Itoa(handler.Port))
	return (&url.URL{
		Scheme:   handler.Protocol,
		Host:     host,
		Path:     handler.Path,
		RawQuery: handler.RawQuery,
	}).String()
}

func formatRouteTarget(route Route) string {
	if strings.TrimSpace(route.Redirect) != "" {
		return "redirect:" + strings.TrimSpace(route.Redirect)
	}
	if route.Handler == nil {
		return "<invalid>"
	}
	if strings.EqualFold(strings.TrimSpace(route.Handler.Protocol), "file") {
		return "handler:file://" + route.Handler.Path
	}
	return formatHandler(*route.Handler)
}

func proxyScheme(protocol string) string {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "ws":
		return "http"
	case "wss":
		return "https"
	default:
		return protocol
	}
}

func usesTLSHandler(protocol string) bool {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "https", "wss":
		return true
	default:
		return false
	}
}

func configureRouteProxyRewrite(proxy *httputil.ReverseProxy, target *url.URL, routePrefix, rewriteHost string) {
	normalizedPrefix := normalizeRoutePrefix(routePrefix)
	if normalizedPrefix == "/" {
		normalizedPrefix = ""
	}
	hostOverride := strings.TrimSpace(rewriteHost)
	// Rewrite runs after the standard proxy removes hop-by-hop headers.
	proxy.Rewrite = func(pr *httputil.ProxyRequest) {
		req := pr.Out
		rewriteProxyURL(req.URL, target, normalizedPrefix)
		if _, ok := req.Header["User-Agent"]; !ok {
			req.Header.Set("User-Agent", "")
		}
		handleProxyForwardedHeaders(req, normalizedPrefix)
		if hostOverride != "" {
			req.Host = hostOverride
		}
	}
}

func rewriteProxyURL(reqURL, target *url.URL, normalizedPrefix string) {
	trimmedPath, trimmedRawPath := trimRoutePrefix(reqURL.Path, reqURL.RawPath, normalizedPrefix)
	cleanSuffix := cleanProxySuffix(trimmedPath)
	if cleanSuffix != trimmedPath || hasPathTraversalSegment(trimmedPath, trimmedRawPath) {
		trimmedPath = cleanSuffix
		trimmedRawPath = ""
	}

	reqURL.Scheme = target.Scheme
	reqURL.Host = target.Host
	reqURL.Path = joinProxyPath(target.Path, trimmedPath)
	if target.RawPath == "" && trimmedRawPath == "" {
		reqURL.RawPath = ""
	} else {
		reqURL.RawPath = joinProxyRawPath(target, trimmedPath, trimmedRawPath)
	}

	if target.RawQuery != "" {
		if reqURL.RawQuery == "" {
			reqURL.RawQuery = target.RawQuery
		} else {
			reqURL.RawQuery = target.RawQuery + "&" + reqURL.RawQuery
		}
	}
}

func joinProxyRawPath(target *url.URL, trimmedPath, trimmedRawPath string) string {
	baseRaw := target.RawPath
	if baseRaw == "" {
		baseRaw = target.EscapedPath()
	}
	suffixRaw := trimmedRawPath
	if suffixRaw == "" {
		suffixRaw = (&url.URL{Path: trimmedPath}).EscapedPath()
	}
	return joinProxyPath(baseRaw, suffixRaw)
}

func trimRoutePrefix(path, rawPath, routePrefix string) (string, string) {
	if routePrefix == "" {
		return path, rawPath
	}

	trimmedPath := path
	if path == routePrefix {
		trimmedPath = ""
	} else if strings.HasPrefix(path, routePrefix+"/") {
		trimmedPath = path[len(routePrefix):]
	}

	trimmedRawPath := rawPath
	if rawPath != "" {
		if rawPath == routePrefix {
			trimmedRawPath = ""
		} else if strings.HasPrefix(rawPath, routePrefix+"/") {
			trimmedRawPath = rawPath[len(routePrefix):]
		}
	}

	return trimmedPath, trimmedRawPath
}

func cleanProxySuffix(suffix string) string {
	if suffix == "" {
		return ""
	}
	cleaned := path.Clean("/" + suffix)
	if cleaned != "/" && strings.HasSuffix(suffix, "/") {
		cleaned += "/"
	}
	return cleaned
}

func joinProxyPath(base, suffix string) string {
	if suffix == "" {
		if base == "" {
			return "/"
		}
		return base
	}
	if base == "" {
		return suffix
	}
	aslash := strings.HasSuffix(base, "/")
	bslash := strings.HasPrefix(suffix, "/")
	switch {
	case aslash && bslash:
		return base + suffix[1:]
	case !aslash && !bslash:
		return base + "/" + suffix
	}
	return base + suffix
}

func configureLocationHeaderRewrite(proxy *httputil.ReverseProxy, matchRe *regexp.Regexp, replace string, rewriteBaseHref bool, routePrefix, handlerBasePath, handlerHost string) {
	proxy.ModifyResponse = func(resp *http.Response) error {
		if resp == nil {
			return nil
		}
		if location := resp.Header.Get("Location"); location != "" {
			rewritten := rewriteLocationToRequestHTTPS(location, resp.Request, handlerHost)
			if matchRe != nil {
				rewritten = matchRe.ReplaceAllString(rewritten, replace)
			}
			if rewritten != location {
				resp.Header.Set("Location", rewritten)
			}
		}

		if rewriteBaseHref {
			return rewriteHTMLBaseHref(resp, routePrefix, handlerBasePath)
		}
		return nil
	}
}

const (
	maxHTMLRewriteBytes   = 1 << 20
	htmlReadInitialCapMin = 512
	htmlReadInitialCapMax = 32 << 10
)

type replayBody struct {
	io.Reader
	io.Closer
}

func rewriteHTMLBaseHref(resp *http.Response, routePrefix, handlerBasePath string) error {
	if !canRewriteHTML(resp) {
		return nil
	}
	body, err := readHTMLPrefix(resp.Body, resp.ContentLength)
	if err != nil {
		// ReverseProxy still owns the original body on ModifyResponse errors.
		return err
	}
	prefix := bytes.NewReader(body)
	if len(body) > maxHTMLRewriteBytes {
		resp.Body = &replayBody{Reader: io.MultiReader(prefix, resp.Body), Closer: resp.Body}
		return nil
	}

	if err := resp.Body.Close(); err != nil {
		resp.Body = http.NoBody // Prevent ReverseProxy from closing the original again.
		return fmt.Errorf("close html body: %w", err)
	}
	baseHref := desiredFrontendBaseHref(routePrefix, handlerBasePath, resp.Request)
	splice, changed := planBaseHrefSplice(body, html.EscapeString(baseHref))
	if !changed {
		resp.Body = io.NopCloser(prefix)
		return nil
	}

	rewrittenLen := len(body) - (splice.end - splice.start) + len(splice.replacement)
	resp.Body = io.NopCloser(io.MultiReader(
		bytes.NewReader(body[:splice.start]),
		strings.NewReader(splice.replacement),
		bytes.NewReader(body[splice.end:]),
	))
	resp.ContentLength = int64(rewrittenLen)
	resp.Header.Set("Content-Length", strconv.Itoa(rewrittenLen))
	for _, field := range []string{
		"Etag", "Last-Modified", "Accept-Ranges", "Content-Md5", "Digest", "Content-Digest", "Repr-Digest", "Trailer",
	} {
		resp.Header.Del(field)
	}
	resp.TransferEncoding = nil
	resp.Trailer = nil
	return nil
}

// readHTMLPrefix uses the declared length only as a sizing hint. The extra byte
// distinguishes an exact-limit HTML body from one that must be streamed unchanged.
func readHTMLPrefix(r io.Reader, length int64) ([]byte, error) {
	const limit = maxHTMLRewriteBytes + 1
	if length <= 0 || length > maxHTMLRewriteBytes {
		body, err := io.ReadAll(io.LimitReader(r, limit))
		if err != nil {
			return nil, fmt.Errorf("read html prefix: %w", err)
		}
		return body, nil
	}
	hint := int(length) + 1
	// Do not reserve a large declared size until actual body bytes have arrived.
	body := make([]byte, 0, max(htmlReadInitialCapMin, min(hint, htmlReadInitialCapMax)))
	for len(body) < limit {
		if len(body) == cap(body) {
			size := hint
			if size <= cap(body) {
				size = min(limit, 2*cap(body))
			}
			next := make([]byte, len(body), size)
			copy(next, body)
			body = next
		}
		n, err := r.Read(body[len(body):cap(body)])
		body = body[:len(body)+n]
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read html prefix: %w", err)
		}
	}
	return body, nil
}

func canRewriteHTML(resp *http.Response) bool {
	if resp == nil || resp.Body == nil || resp.Body == http.NoBody || resp.Uncompressed || resp.StatusCode != http.StatusOK ||
		resp.ContentLength > maxHTMLRewriteBytes || resp.Header.Get("Content-Range") != "" ||
		(resp.Request != nil && resp.Request.Method == http.MethodHead) {
		return false
	}
	for _, encoding := range resp.Header.Values("Content-Encoding") {
		if encoding = strings.TrimSpace(encoding); encoding != "" && !strings.EqualFold(encoding, "identity") {
			return false
		}
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return err == nil && (mediaType == "text/html" || mediaType == "application/xhtml+xml")
}

func desiredFrontendBaseHref(routePrefix, handlerBasePath string, req *http.Request) string {
	backendPath := "/"
	if req != nil && req.URL != nil && strings.TrimSpace(req.URL.Path) != "" {
		backendPath = req.URL.Path
	}
	rel := stripBasePathPrefix(backendPath, handlerBasePath)
	dir := path.Dir(rel)
	if dir == "." {
		dir = "/"
	}
	if !strings.HasPrefix(dir, "/") {
		dir = "/" + dir
	}
	frontend := joinProxyPath(normalizeRoutePrefix(routePrefix), dir)
	if frontend == "" {
		frontend = "/"
	}
	if !strings.HasSuffix(frontend, "/") {
		frontend += "/"
	}
	return frontend
}

func stripBasePathPrefix(fullPath, basePath string) string {
	full := strings.TrimSpace(fullPath)
	if full == "" {
		full = "/"
	}
	if !strings.HasPrefix(full, "/") {
		full = "/" + full
	}

	base := strings.TrimSpace(basePath)
	if base == "" || base == "/" {
		return full
	}
	if !strings.HasPrefix(base, "/") {
		base = "/" + base
	}
	base = strings.TrimRight(base, "/")

	if full == base {
		return "/"
	}
	if strings.HasPrefix(full, base+"/") {
		return full[len(base):]
	}
	return full
}

func normalizeRoutePrefix(routePrefix string) string {
	p := strings.TrimSpace(routePrefix)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if p != "/" {
		p = strings.TrimRight(p, "/")
	}
	if p == "" {
		return "/"
	}
	return p
}

var (
	headTagRe      = regexp.MustCompile(`(?is)<head\b[^>]*>`)
	headCloseTagRe = regexp.MustCompile(`(?is)</head\s*>`)
	baseTagRe      = regexp.MustCompile(`(?is)<base\b[^>]*>`)
	htmlTagRe      = regexp.MustCompile(`(?is)<html\b[^>]*>`)
	bodyTagRe      = regexp.MustCompile(`(?is)<body\b[^>]*>`)
	hrefAttrRe     = regexp.MustCompile(`(?is)\bhref\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
)

type htmlSplice struct {
	start       int
	end         int
	replacement string
}

func planBaseHrefSplice(body []byte, href string) (htmlSplice, bool) {
	baseTag := `<base href="` + href + `">`

	headLoc := headTagRe.FindIndex(body)
	if headLoc == nil {
		insert := `<head>` + baseTag + `</head>`
		if htmlLoc := htmlTagRe.FindIndex(body); htmlLoc != nil {
			return htmlSplice{start: htmlLoc[1], end: htmlLoc[1], replacement: insert}, true
		}
		if bodyLoc := bodyTagRe.FindIndex(body); bodyLoc != nil {
			return htmlSplice{start: bodyLoc[0], end: bodyLoc[0], replacement: insert}, true
		}
		return htmlSplice{start: 0, end: 0, replacement: insert}, true
	}

	headStart := headLoc[1]
	headCloseRel := headCloseTagRe.FindIndex(body[headStart:])
	headEnd := len(body)
	if headCloseRel != nil {
		headEnd = headStart + headCloseRel[0]
	}

	baseLoc := baseTagRe.FindIndex(body[headStart:headEnd])
	if baseLoc != nil {
		start, end := headStart+baseLoc[0], headStart+baseLoc[1]
		orig := string(body[start:end])
		repl := replaceOrInsertHrefAttr(orig, href)
		if repl == orig {
			return htmlSplice{}, false
		}
		return htmlSplice{start: start, end: end, replacement: repl}, true
	}

	return htmlSplice{start: headStart, end: headStart, replacement: baseTag}, true
}

func replaceOrInsertHrefAttr(baseTag, href string) string {
	hrefQuoted := `"` + href + `"`
	if loc := hrefAttrRe.FindStringIndex(baseTag); loc != nil {
		return baseTag[:loc[0]] + "href=" + hrefQuoted + baseTag[loc[1]:]
	}
	trimmed := strings.TrimRight(baseTag, ">")
	if strings.HasSuffix(trimmed, "/") {
		trimmed = strings.TrimRight(strings.TrimSpace(trimmed[:len(trimmed)-1]), " ")
		return trimmed + " href=" + hrefQuoted + "/>"
	}
	return trimmed + " href=" + hrefQuoted + ">"
}

func rewriteLocationToRequestHTTPS(location string, req *http.Request, handlerHost string) string {
	parsed, err := url.Parse(location)
	if err != nil {
		return location
	}
	if parsed.Host == "" && parsed.Scheme == "" && !strings.HasPrefix(location, "//") {
		return location
	}

	if handlerHost != "" && parsed.Host != "" && sameHostName(parsed.Hostname(), handlerHost) {
		path := parsed.EscapedPath()
		if path == "" {
			path = "/"
		}
		if parsed.RawQuery != "" {
			path += "?" + parsed.RawQuery
		}
		if parsed.Fragment != "" {
			path += "#" + parsed.Fragment
		}
		return path
	}

	if req == nil {
		return location
	}

	requestHost := requestFQDN(req.Host)
	if requestHost == "" {
		return location
	}

	parsed.Scheme = "https"
	parsed.Host = requestHost
	return parsed.String()
}

func sameHostName(left, right string) bool {
	left = strings.TrimSpace(left)
	right = strings.TrimSpace(right)
	if left == "" || right == "" {
		return false
	}
	leftHost := strings.TrimPrefix(left, "[")
	leftHost = strings.TrimSuffix(leftHost, "]")
	rightHost := strings.TrimPrefix(right, "[")
	rightHost = strings.TrimSuffix(rightHost, "]")
	if leftHost == "" || rightHost == "" {
		return false
	}
	if colon := strings.LastIndex(leftHost, ":"); colon != -1 && !strings.Contains(leftHost[:colon], ":") {
		leftHost = leftHost[:colon]
	}
	if colon := strings.LastIndex(rightHost, ":"); colon != -1 && !strings.Contains(rightHost[:colon], ":") {
		rightHost = rightHost[:colon]
	}
	return strings.EqualFold(leftHost, rightHost)
}

func requestFQDN(host string) string {
	hostname, _ := splitRequestHostPort(host)
	if hostname != "" {
		return hostname
	}
	trimmed := strings.TrimSpace(host)
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		return strings.Trim(trimmed, "[]")
	}
	return trimmed
}

func loadTrustedCertPool(certPath string) (*x509.CertPool, error) {
	pool, err := app.LoadTrustedCertPool(certPath)
	if err != nil {
		return nil, fmt.Errorf("load trusted cert pool: %w", err)
	}
	return pool, nil
}

func remoteAddrHost(addr string) string {
	if addr == "" {
		return ""
	}
	if i := strings.LastIndexByte(addr, ':'); i > 0 {
		switch {
		case addr[0] == '[':
			if end := strings.LastIndexByte(addr, ']'); end > 0 && end < i {
				return addr[1:end]
			}
		case strings.IndexByte(addr, ':') == i:
			return addr[:i]
		}
	}
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		return host
	}
	return addr
}

type statusRecorder struct {
	http.ResponseWriter
	tunnels *tunnelSet
	tunnel  *trackedTunnel
	status  int
	size    int
}

func (r *statusRecorder) WriteHeader(statusCode int) {
	r.ResponseWriter.WriteHeader(statusCode)
	if r.status == 0 && (statusCode >= 200 || statusCode == http.StatusSwitchingProtocols) {
		r.status = statusCode
	}
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.size += n
	if err != nil {
		return n, fmt.Errorf("write response body: %w", err)
	}
	return n, nil
}

func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buf, err := http.NewResponseController(r.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, fmt.Errorf("hijack response: %w", err)
	}
	if r.tunnels != nil {
		tunnel, trackErr := r.tunnels.track(conn)
		if trackErr != nil {
			return nil, nil, fmt.Errorf("track upgraded connection: %w", trackErr)
		}
		r.tunnel = tunnel
		conn = tunnel
	}
	if r.status == 0 {
		r.status = http.StatusSwitchingProtocols
	}
	return conn, buf, nil
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (r *statusRecorder) FlushError() error {
	if err := http.NewResponseController(r.ResponseWriter).Flush(); err != nil {
		return fmt.Errorf("flush response: %w", err)
	}
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return nil
}

type flushStatusRecorder struct {
	*statusRecorder
}

func (r *flushStatusRecorder) Flush() {
	_ = r.FlushError() // http.Flusher has no error return; ResponseController uses FlushError instead.
}

type pooledStatusRecorder struct {
	statusRecorder
	flusher flushStatusRecorder
}

func accessLogMiddleware(next http.Handler, logger *log.Logger, tunnels *tunnelSet) http.Handler {
	var recorders sync.Pool
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		if isWebSocketUpgrade(r) {
			ip, uri, agent := handleRequestRemoteIP(r), accessLogURI(r.URL), r.UserAgent()
			line := formatAccessLogLine(start, ip, r.Method, uri, []byte(" s=ws_start a="), agent)
			_ = logger.Output(2, line) // Like Print, access logging does not fail requests.
		}
		pooled, ok := recorders.Get().(*pooledStatusRecorder)
		if !ok {
			pooled = new(pooledStatusRecorder)
			pooled.flusher.statusRecorder = &pooled.statusRecorder
		}
		rec := &pooled.statusRecorder
		*rec = statusRecorder{ResponseWriter: w, tunnels: tunnels}
		defer func() {
			if rec.tunnel != nil {
				tunnels.release(rec.tunnel)
			}
			// Keep no request or connection references in idle recorders.
			*rec = statusRecorder{}
			recorders.Put(pooled)
		}()
		var writer http.ResponseWriter = rec
		if _, ok := w.(http.Flusher); ok {
			writer = &pooled.flusher
		}
		next.ServeHTTP(writer, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		dur := time.Since(start)

		line := buildAccessLogLine(
			start,
			handleRequestRemoteIP(r),
			r.Method,
			accessLogURI(r.URL),
			rec.status,
			rec.size,
			dur.Milliseconds(),
			r.UserAgent(),
		)
		_ = logger.Output(2, line)
	})
}

type logURI struct {
	path, query string
	hasQuery    bool
}

func accessLogURI(u *url.URL) logURI {
	if u.Opaque != "" {
		return logURI{path: u.RequestURI()}
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return logURI{path: path, query: u.RawQuery, hasQuery: u.ForceQuery || u.RawQuery != ""}
}

func (u logURI) len() int {
	if u.hasQuery {
		return len(u.path) + 1 + len(u.query)
	}
	return len(u.path)
}

func buildAccessLogLine(start time.Time, ip, method string, uri logURI, status, size int, durationMs int64, userAgent string) string {
	var numbers [72]byte // Four 3-byte labels and up to 20 decimal bytes per int64.
	out := strconv.AppendInt(append(numbers[:0], " c="...), int64(status), 10)
	out = strconv.AppendInt(append(out, " b="...), int64(size), 10)
	out = strconv.AppendInt(append(out, " d="...), durationMs, 10)
	return formatAccessLogLine(start, ip, method, uri, append(out, " a="...), userAgent)
}

func formatAccessLogLine(start time.Time, ip, method string, uri logURI, suffix []byte, userAgent string) string {
	var timestamp [len(time.RFC3339)]byte
	stamp := start.UTC().AppendFormat(timestamp[:0], time.RFC3339)
	var quote [256]byte
	agent := strconv.AppendQuote(quote[:0], userAgent)
	var line strings.Builder
	const prefixLabels = len("t= i= x= u=")
	line.Grow(prefixLabels + len(stamp) + len(ip) + len(method) + uri.len() + len(suffix) + len(agent))
	line.WriteString("t=")
	line.Write(stamp)
	line.WriteString(" i=")
	line.WriteString(ip)
	line.WriteString(" x=")
	line.WriteString(method)
	line.WriteString(" u=")
	line.WriteString(uri.path)
	if uri.hasQuery {
		line.WriteByte('?')
		line.WriteString(uri.query)
	}
	line.Write(suffix)
	line.Write(agent)
	return line.String()
}
