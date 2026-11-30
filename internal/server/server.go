package server

import (
	"bufio"
	"bytes"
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
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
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
	route    *routeProxy
	fallback *routeProxy
	children map[byte]*routeTrieNode
}

const (
	acmeChallengeURLPrefix = "/.well-known/acme-challenge/"
	acmeChallengeJailDir   = "/acme-challenge"
)

var reverseProxyBufferPool = &byteSlicePool{pool: sync.Pool{}}

type byteSlicePool struct {
	pool sync.Pool
}

type errorLogLimiter struct {
	windowSec  atomic.Int64
	suppressed atomic.Uint64
}

func (p *byteSlicePool) Get() []byte {
	if buf, ok := p.pool.Get().([]byte); ok && len(buf) == 32*1024 {
		return buf
	}
	return make([]byte, 32*1024)
}

func (p *byteSlicePool) Put(b []byte) {
	if cap(b) < 32*1024 {
		return
	}
	p.pool.Put(b[:32*1024])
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
	transportCache := make(map[string]http.RoundTripper)

	for _, r := range cfg.Routes {
		prefix := normalizeRoutePrefix(r.Path)
		allowedIPv4Ranges := normalizeIPv4Ranges(r.AllowedIPv4Ranges)

		hasRedirect := strings.TrimSpace(r.Redirect) != ""
		if hasRedirect {
			routes = append(routes, routeProxy{
				prefix:            prefix,
				redirectTarget:    strings.TrimSpace(r.Redirect),
				allowedIPv4Ranges: allowedIPv4Ranges,
			})
		}

		if r.Handler == nil {
			if !hasRedirect {
				return nil, fmt.Errorf("route for path %q has no handler", prefix)
			}
			continue
		}
		handlerCfg := *r.Handler
		if strings.EqualFold(strings.TrimSpace(handlerCfg.Protocol), "file") {
			localHandler, localErr := newLocalFileHandler(prefix, handlerCfg.Path, r.Browse)
			if localErr != nil {
				return nil, fmt.Errorf("configure local file handler for path %q: %w", prefix, localErr)
			}
			routes = append(routes, routeProxy{prefix: prefix, localHandler: localHandler, allowedIPv4Ranges: allowedIPv4Ranges})
			continue
		}

		targetURL := handlerURL(handlerCfg)
		handler := targetURL.String()

		proxy := httputil.NewSingleHostReverseProxy(targetURL)
		proxy.BufferPool = reverseProxyBufferPool
		configureRouteProxyDirector(proxy, targetURL, prefix, r.RewriteHost)

		var locationRewriteRe *regexp.Regexp
		locationReplace := ""
		if r.RewriteLocation != nil {
			compiled, compileErr := regexp.Compile(normalizeRegexPattern(r.RewriteLocation.Match))
			if compileErr != nil {
				return nil, fmt.Errorf("compile rewrite_location.match for path %q: %w", prefix, compileErr)
			}
			locationRewriteRe = compiled
			locationReplace = r.RewriteLocation.Replace
		}
		// Rewriting HTML base href can be expensive because it requires
		// buffering and rewriting response bodies. Keep it opt-in.
		rewriteBaseHref := false
		if r.RewriteBaseHref != nil {
			rewriteBaseHref = *r.RewriteBaseHref
		}
		configureLocationHeaderRewrite(proxy, locationRewriteRe, locationReplace, rewriteBaseHref, prefix, targetURL.Path, targetURL.Host)
		transport, transportErr := getOrCreateRouteTransport(transportCache, handlerCfg, true)
		if transportErr != nil {
			return nil, fmt.Errorf("configure transport for path %q: %w", prefix, transportErr)
		}
		proxy.Transport = transport
		proxyErrorLimiter := &errorLogLimiter{}
		proxy.ErrorHandler = func(w http.ResponseWriter, req *http.Request, proxyErr error) {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			logNow, suppressed := proxyErrorLimiter.shouldLog(time.Now())
			if !logNow {
				return
			}
			if suppressed > 0 {
				errLog.Printf("proxy_error handler=%q path=%q err=%v suppressed=%d", handler, req.URL.Path, proxyErr, suppressed)
				return
			}
			errLog.Printf("proxy_error handler=%q path=%q err=%v", handler, req.URL.Path, proxyErr)
		}

		var wsProxy *httputil.ReverseProxy
		if r.WebsocketHandler != nil {
			wsCfg := *r.WebsocketHandler
			wsTargetURL := handlerURL(wsCfg)
			wsTarget := wsTargetURL.String()
			wsProxy = httputil.NewSingleHostReverseProxy(wsTargetURL)
			wsProxy.BufferPool = reverseProxyBufferPool
			configureRouteProxyDirector(wsProxy, wsTargetURL, prefix, r.RewriteHost)
			configureLocationHeaderRewrite(wsProxy, locationRewriteRe, locationReplace, rewriteBaseHref, prefix, wsTargetURL.Path, wsTargetURL.Host)
			wsTransport, wsTransportErr := getOrCreateRouteTransport(transportCache, wsCfg, false)
			if wsTransportErr != nil {
				return nil, fmt.Errorf("configure websocket transport for path %q: %w", prefix, wsTransportErr)
			}
			wsProxy.Transport = wsTransport
			wsProxyErrorLimiter := &errorLogLimiter{}
			wsProxy.ErrorHandler = func(w http.ResponseWriter, req *http.Request, proxyErr error) {
				http.Error(w, "Bad Gateway", http.StatusBadGateway)
				logNow, suppressed := wsProxyErrorLimiter.shouldLog(time.Now())
				if !logNow {
					return
				}
				if suppressed > 0 {
					errLog.Printf("websocket_proxy_error handler=%q path=%q err=%v suppressed=%d", wsTarget, req.URL.Path, proxyErr, suppressed)
					return
				}
				errLog.Printf("websocket_proxy_error handler=%q path=%q err=%v", wsTarget, req.URL.Path, proxyErr)
			}
		}

		routes = append(routes, routeProxy{
			prefix:            prefix,
			proxy:             proxy,
			websocketProxy:    wsProxy,
			allowedIPv4Ranges: allowedIPv4Ranges,
		})
	}

	sort.Slice(routes, func(i, j int) bool {
		return len(routes[i].prefix) > len(routes[j].prefix)
	})

	return routes, nil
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
		if node.route == nil {
			node.route = route
		} else if node.route.redirectTarget != "" && route.redirectTarget == "" {
			node.fallback = route
		} else if node.route.redirectTarget == "" && route.redirectTarget != "" {
			node.route = route
			if node.fallback == nil {
				node.fallback = route
			}
		} else {
			node.route = route
		}
	}
	return root
}

func (t *routeTrieNode) match(path string) *routeProxy {
	if t == nil {
		return nil
	}

	normalizedPath := normalizeMatchPath(path)
	node := t
	matched := (*routeProxy)(nil)
	for i := 0; i < len(normalizedPath); i++ {
		next := node.children[normalizedPath[i]]
		if next == nil {
			break
		}
		node = next
		if node.route != nil {
			candidate := node.route
			if candidate.redirectTarget != "" && normalizedPath != "/" && node.fallback != nil {
				candidate = node.fallback
			}
			if candidate != nil {
				matched = candidate
			}
		}
	}
	return matched
}

func normalizeMatchPath(path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	if trimmed != "/" {
		trimmed = strings.TrimRight(trimmed, "/")
		if trimmed == "" {
			return "/"
		}
	}
	return trimmed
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
	sort.Slice(out, func(i, j int) bool {
		if out[i].Start == out[j].Start {
			return out[i].End < out[j].End
		}
		return out[i].Start < out[j].Start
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

func configureRouteProxyDirector(proxy *httputil.ReverseProxy, target *url.URL, routePrefix string, rewriteHost string) {
	targetQuery := target.RawQuery
	normalizedPrefix := normalizeRoutePrefix(routePrefix)
	if normalizedPrefix == "/" {
		normalizedPrefix = ""
	}
	forwardedPrefix := normalizedPrefix
	proxy.Director = func(req *http.Request) {
		trimmedPath, trimmedRawPath := trimRoutePrefix(req.URL.Path, req.URL.RawPath, normalizedPrefix)

		req.URL.Scheme = target.Scheme
		req.URL.Host = target.Host
		req.URL.Path = joinProxyPath(target.Path, trimmedPath)
		if target.RawPath == "" && trimmedRawPath == "" {
			req.URL.RawPath = ""
		} else {
			req.URL.RawPath = joinProxyPath(target.RawPath, trimmedRawPath)
		}

		switch {
		case targetQuery == "":
			// keep request query as-is
		case req.URL.RawQuery == "":
			req.URL.RawQuery = targetQuery
		default:
			req.URL.RawQuery = targetQuery + "&" + req.URL.RawQuery
		}

		if _, ok := req.Header["User-Agent"]; !ok {
			req.Header.Set("User-Agent", "")
		}
		if hostOverride := strings.TrimSpace(rewriteHost); hostOverride != "" {
			req.Host = hostOverride
		}
		handleProxyForwardedHeaders(req, forwardedPrefix)
	}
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
		location := resp.Header.Get("Location")
		if location == "" {
			// no location header rewrite needed
		} else {
			rewritten := rewriteLocationToRequestHTTPS(location, resp.Request, handlerHost)
			if matchRe != nil {
				rewritten = matchRe.ReplaceAllString(rewritten, replace)
			}
			if rewritten != location {
				resp.Header.Set("Location", rewritten)
			}
		}

		if rewriteBaseHref {
			if err := rewriteHTMLBaseHref(resp, routePrefix, handlerBasePath); err != nil {
				return err
			}
		}
		return nil
	}
}

const maxHTMLRewriteBytes = 1 << 20

type replayBody struct {
	io.Reader
	io.Closer
}

func rewriteHTMLBaseHref(resp *http.Response, routePrefix, handlerBasePath string) error {
	if !canRewriteHTML(resp) {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHTMLRewriteBytes+1))
	if err != nil {
		// ReverseProxy still owns the original body on ModifyResponse errors.
		return fmt.Errorf("read html prefix: %w", err)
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
	rewrittenBody, changed := injectOrReplaceBaseHref(body, html.EscapeString(baseHref))
	if !changed {
		resp.Body = io.NopCloser(prefix)
		return nil
	}

	resp.Body = io.NopCloser(bytes.NewReader(rewrittenBody))
	resp.ContentLength = int64(len(rewrittenBody))
	resp.Header.Set("Content-Length", strconv.Itoa(len(rewrittenBody)))
	for _, field := range []string{
		"Etag", "Last-Modified", "Accept-Ranges", "Content-Md5", "Digest", "Content-Digest", "Repr-Digest", "Trailer",
	} {
		resp.Header.Del(field)
	}
	resp.TransferEncoding = nil
	resp.Trailer = nil
	return nil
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

func injectOrReplaceBaseHref(body []byte, href string) ([]byte, bool) {
	baseTag := `<base href="` + href + `">`

	headLoc := headTagRe.FindIndex(body)
	if headLoc == nil {
		insert := `<head>` + baseTag + `</head>`
		if htmlLoc := htmlTagRe.FindIndex(body); htmlLoc != nil {
			return spliceHTML(body, htmlLoc[1], htmlLoc[1], insert), true
		}
		if bodyLoc := bodyTagRe.FindIndex(body); bodyLoc != nil {
			return spliceHTML(body, bodyLoc[0], bodyLoc[0], insert), true
		}
		return spliceHTML(body, 0, 0, insert), true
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
			return body, false
		}
		return spliceHTML(body, start, end, repl), true
	}

	return spliceHTML(body, headStart, headStart, baseTag), true
}

func spliceHTML(body []byte, start, end int, replacement string) []byte {
	out := make([]byte, 0, len(body)-(end-start)+len(replacement))
	out = append(out, body[:start]...)
	out = append(out, replacement...)
	return append(out, body[end:]...)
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
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", certPath, err)
	}

	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if ok := pool.AppendCertsFromPEM(pemBytes); !ok {
		return nil, fmt.Errorf("no certificates found in PEM data")
	}
	return pool, nil
}

func clientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if i := strings.IndexByte(xff, ','); i >= 0 {
			return strings.TrimSpace(xff[:i])
		}
		return xff
	}

	return remoteAddrHost(r.RemoteAddr)
}

func remoteAddrHost(addr string) string {
	if addr == "" {
		return ""
	}
	if i := strings.LastIndexByte(addr, ':'); i > 0 {
		if addr[0] == '[' {
			if end := strings.LastIndexByte(addr, ']'); end > 0 && end < i {
				return addr[1:end]
			}
		} else if strings.IndexByte(addr, ':') == i {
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
	return n, err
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

func (r flushStatusRecorder) Flush() {
	_ = r.FlushError() // http.Flusher has no error return; ResponseController uses FlushError instead.
}

func accessLogMiddleware(next http.Handler, logger *log.Logger, tunnels *tunnelSet) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		if isWebSocketUpgrade(r) {
			logger.Print(buildWebSocketAccessStartLogLine(
				start,
				clientIP(r),
				r.Method,
				r.URL.RequestURI(),
				r.UserAgent(),
			))
		}
		rec := &statusRecorder{ResponseWriter: w, tunnels: tunnels}
		defer func() {
			if rec.tunnel != nil {
				tunnels.release(rec.tunnel)
			}
		}()
		var writer http.ResponseWriter = rec
		if _, ok := w.(http.Flusher); ok {
			writer = flushStatusRecorder{rec}
		}
		next.ServeHTTP(writer, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		dur := time.Since(start)

		logger.Print(buildAccessLogLine(
			start,
			clientIP(r),
			r.Method,
			r.URL.RequestURI(),
			rec.status,
			rec.size,
			dur.Milliseconds(),
			r.UserAgent(),
		))
	})
}

func buildWebSocketAccessStartLogLine(start time.Time, ip, method, uri, userAgent string) string {
	var b strings.Builder
	b.Grow(len(ip) + len(method) + len(uri) + len(userAgent) + 96)

	start = start.UTC()
	b.WriteString("t=")
	var timeBuf [len(time.RFC3339)]byte
	b.Write(start.AppendFormat(timeBuf[:0], time.RFC3339))
	b.WriteString(" i=")
	b.WriteString(ip)
	b.WriteString(" x=")
	b.WriteString(method)
	b.WriteString(" u=")
	b.WriteString(uri)
	b.WriteString(" s=ws_start")
	b.WriteString(" a=")
	appendQuotedStringToBuilder(&b, userAgent)

	return b.String()
}

func buildAccessLogLine(start time.Time, ip, method, uri string, status, size int, durationMs int64, userAgent string) string {
	var b strings.Builder
	b.Grow(len(ip) + len(method) + len(uri) + len(userAgent) + 96)

	start = start.UTC()
	b.WriteString("t=")
	var timeBuf [len(time.RFC3339)]byte
	b.Write(start.AppendFormat(timeBuf[:0], time.RFC3339))
	b.WriteString(" i=")
	b.WriteString(ip)
	b.WriteString(" x=")
	b.WriteString(method)
	b.WriteString(" u=")
	b.WriteString(uri)
	b.WriteString(" c=")
	appendIntToBuilder(&b, int64(status))
	b.WriteString(" b=")
	appendIntToBuilder(&b, int64(size))
	b.WriteString(" d=")
	appendIntToBuilder(&b, durationMs)
	b.WriteString(" a=")
	appendQuotedStringToBuilder(&b, userAgent)

	return b.String()
}

func appendIntToBuilder(b *strings.Builder, v int64) {
	var buf [20]byte
	out := strconv.AppendInt(buf[:0], v, 10)
	b.Write(out)
}

func appendQuotedStringToBuilder(b *strings.Builder, value string) {
	var local [256]byte
	quoted := strconv.AppendQuote(local[:0], value)
	b.Write(quoted)
}
