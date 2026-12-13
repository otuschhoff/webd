package cli

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"webd/internal/app"
	"webd/internal/server"
)

// TrustedCA configures an explicit CA certificate file used to verify a TLS upstream.
type TrustedCA struct {
	Name     string `yaml:"name" json:"name"`
	CertPath string `yaml:"cert_path" json:"cert_path"`
}

// RewriteLocation defines a regular-expression replacement applied to upstream Location headers.
type RewriteLocation struct {
	Match   string `yaml:"match" json:"match"`
	Replace string `yaml:"replace" json:"replace"`
}

// Templates defines reusable IPv4 allow-list and handler URL macros for source YAML configs.
type Templates struct {
	IPv4    map[string][]string `yaml:"ipv4,omitempty" json:"ipv4,omitempty"`
	Handler map[string]string   `yaml:"handler,omitempty" json:"handler,omitempty"`
}

// WebsocketValue is the YAML-decoded value of the websocket field on a route.
// A nil pointer means auto-derive ws/wss from the primary handler URL.
// false disables WebSocket upgrade handling for the route.
// A non-empty URL string routes WebSocket upgrades to that explicit backend.
type WebsocketValue struct {
	disabled bool
	url      string
}

// IsDisabled reports whether websocket handling was explicitly disabled.
func (w *WebsocketValue) IsDisabled() bool {
	if w == nil {
		return false
	}
	return w.disabled
}

// URL returns the explicit override URL, or empty string for auto-derive.
func (w *WebsocketValue) URL() string {
	if w == nil {
		return ""
	}
	return w.url
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (w *WebsocketValue) UnmarshalYAML(value *yaml.Node) error {
	switch value.Tag {
	case "!!bool":
		var b bool
		if err := value.Decode(&b); err != nil {
			return fmt.Errorf("decode websocket boolean: %w", err)
		}
		if b {
			return fmt.Errorf("websocket: true is not valid; omit the field for auto-detection or provide a URL")
		}
		w.disabled = true
		return nil
	case "!!str", "":
		var s string
		if err := value.Decode(&s); err != nil {
			return fmt.Errorf("decode websocket URL: %w", err)
		}
		w.url = strings.TrimSpace(s)
		return nil
	default:
		return fmt.Errorf("websocket must be a URL string or false, got %s", value.Tag)
	}
}

// MarshalYAML implements yaml.Marshaler.
func (w *WebsocketValue) MarshalYAML() (any, error) {
	if w == nil {
		return nil, nil
	}
	if w.disabled {
		return false, nil
	}
	return w.url, nil
}

// Route maps a URL path prefix to a handler base URL.
type Route struct {
	// Path is matched against the incoming request path.
	Path string `yaml:"path" json:"path"`
	// Handler is the absolute HTTP/HTTPS/WS/WSS/file handler URL.
	Handler string `yaml:"handler,omitempty" json:"handler,omitempty"`
	// Redirect is the target of an HTTP 301. It can be paired with Handler.
	Redirect string `yaml:"redirect,omitempty" json:"redirect,omitempty"`
	// AllowedIPv4 optionally restricts this route to specific IPv4 addresses, ranges, and/or CIDRs.
	AllowedIPv4 []string `yaml:"allowed_ipv4,omitempty" json:"allowed_ipv4,omitempty"`
	// Websocket configures WebSocket upgrade handling for this route.
	// Absent (nil): auto-derive ws:// or wss:// from the primary handler URL.
	// false: disable WebSocket upgrade detection entirely for this route.
	// A URL string: override the WebSocket backend (e.g. different port).
	Websocket *WebsocketValue `yaml:"websocket,omitempty" json:"-"`
	// RewriteLocation rewrites upstream Location response header values using a regex.
	RewriteLocation *RewriteLocation `yaml:"rewrite_location,omitempty" json:"rewrite_location,omitempty"`
	// RewriteBaseHref controls HTML <base href> normalization for proxied handlers.
	// Rewriting is disabled unless explicitly enabled.
	RewriteBaseHref *bool `yaml:"rewrite_base_href,omitempty" json:"rewrite_base_href,omitempty"`
	// RewriteHost overrides the Host header sent to the backend for proxied handlers.
	RewriteHost string `yaml:"rewrite_host,omitempty" json:"rewrite_host,omitempty"`
	// Browse enables directory listing when a file:// handler maps to a directory path.
	Browse bool `yaml:"browse,omitempty" json:"browse,omitempty"`
	// Insecure enables endpoint certificate pinning for https/wss handlers.
	Insecure bool `yaml:"insecure,omitempty" json:"insecure,omitempty"`
	// AbortiveClose makes backend sockets use abortive close (RST) instead of graceful FIN.
	AbortiveClose bool `yaml:"abortive_close,omitempty" json:"abortive_close,omitempty"`
	// TrustedCA identifies a PEM CA bundle that should verify this handler TLS server.
	TrustedCA *TrustedCA `yaml:"trusted_ca,omitempty" json:"trusted_ca,omitempty"`
}

// Config is the root YAML configuration for reverse-proxy routes.
type Config struct {
	Templates *Templates `yaml:"templates,omitempty" json:"templates,omitempty"`
	Routes    []Route    `yaml:"routes" json:"routes"`
}

// Load reads, parses, and validates a YAML configuration file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return buildAutoConfig(), nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return buildAutoConfig(), nil
	}

	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s as yaml: %w", path, err)
	}
	if len(cfg.Routes) == 0 {
		return buildAutoConfig(), nil
	}

	var sourceRaw any
	if err := yaml.Unmarshal(b, &sourceRaw); err != nil {
		return nil, fmt.Errorf("parse config %s as yaml: %w", path, err)
	}
	if err := app.ValidateSourceConfig(normalizeYAMLValue(sourceRaw)); err != nil {
		return nil, fmt.Errorf("validate config %s against json schema: %w", path, err)
	}

	if err := expandRoutePathGlobs(&cfg); err != nil {
		return nil, err
	}

	if err := resolveTemplates(&cfg); err != nil {
		return nil, err
	}

	if err := Validate(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func buildAutoConfig() *Config {
	fqdn, err := localFQDNResolver()
	if err != nil || strings.TrimSpace(fqdn) == "" {
		fqdn = "localhost"
	}
	routeHost := redirectHostFromFQDN(fqdn)
	return &Config{Routes: []Route{{Path: "/", Redirect: "https://" + routeHost}}}
}

func redirectHostFromFQDN(fqdn string) string {
	clean := strings.TrimSpace(strings.TrimSuffix(fqdn, "."))
	if clean == "" {
		return "localhost"
	}
	parts := strings.Split(clean, ".")
	if len(parts) <= 1 {
		return clean
	}
	return strings.Join(parts[1:], ".")
}

const maxExpandedPathVariants = 1024

func expandRoutePathGlobs(cfg *Config) error {
	if cfg == nil || len(cfg.Routes) == 0 {
		return nil
	}

	expanded := make([]Route, 0, len(cfg.Routes))
	for _, route := range cfg.Routes {
		paths, err := expandPathGlobVariants(route.Path)
		if err != nil {
			return fmt.Errorf("expand route path glob %q: %w", strings.TrimSpace(route.Path), err)
		}
		for _, p := range paths {
			clone := route
			clone.Path = p
			if route.Websocket != nil {
				wsCopy := *route.Websocket
				clone.Websocket = &wsCopy
			}
			expanded = append(expanded, clone)
		}
	}
	cfg.Routes = expanded
	return nil
}

func expandPathGlobVariants(path string) ([]string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return []string{path}, nil
	}

	variants, err := expandPathToken(trimmed)
	if err != nil {
		return nil, err
	}

	uniq := make([]string, 0, len(variants))
	seen := make(map[string]struct{}, len(variants))
	for _, v := range variants {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		uniq = append(uniq, v)
	}
	return uniq, nil
}

func expandPathToken(input string) ([]string, error) {
	idx, openCh, closeCh, kind := nextExpansionDelimiter(input)
	if idx < 0 {
		return []string{input}, nil
	}

	closeIdx, err := findMatchingDelimiter(input, idx, openCh, closeCh)
	if err != nil {
		return nil, err
	}

	expandedSuffix, err := expandPathToken(input[closeIdx+1:])
	if err != nil {
		return nil, err
	}

	inner := input[idx+1 : closeIdx]
	var variants []string
	if kind == "curly" {
		variants, err = splitBraceOptions(inner)
	} else {
		variants, err = expandBracketClass(inner)
	}
	if err != nil {
		return nil, err
	}

	return combinePathVariants(input[:idx], variants, expandedSuffix)
}

func nextExpansionDelimiter(input string) (int, byte, byte, string) {
	idxCurly := strings.IndexByte(input, '{')
	idxSquare := strings.IndexByte(input, '[')
	if idxCurly >= 0 && (idxSquare < 0 || idxCurly < idxSquare) {
		return idxCurly, '{', '}', "curly"
	}
	if idxSquare >= 0 {
		return idxSquare, '[', ']', "square"
	}
	return -1, 0, 0, ""
}

func combinePathVariants(prefix string, variants, suffixes []string) ([]string, error) {
	out := make([]string, 0, len(variants)*len(suffixes))
	for _, v := range variants {
		for _, s := range suffixes {
			out = append(out, prefix+v+s)
			if len(out) > maxExpandedPathVariants {
				return nil, fmt.Errorf("too many expanded paths (>%d)", maxExpandedPathVariants)
			}
		}
	}
	return out, nil
}

func findMatchingDelimiter(s string, openIdx int, openCh, closeCh byte) (int, error) {
	depth := 0
	for i := openIdx; i < len(s); i++ {
		if s[i] == openCh {
			depth++
			continue
		}
		if s[i] == closeCh {
			depth--
			if depth == 0 {
				return i, nil
			}
		}
	}
	return -1, fmt.Errorf("unmatched %q in %q", string(openCh), s)
}

func splitBraceOptions(s string) ([]string, error) {
	parts := make([]string, 0)
	start := 0
	depthCurly := 0
	depthSquare := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depthCurly++
		case '}':
			if depthCurly > 0 {
				depthCurly--
			}
		case '[':
			depthSquare++
		case ']':
			if depthSquare > 0 {
				depthSquare--
			}
		case ',':
			if depthCurly == 0 && depthSquare == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty brace expression")
	}
	for _, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("empty option in brace expression")
		}
	}
	return parts, nil
}

func expandBracketClass(classBody string) ([]string, error) {
	if classBody == "" {
		return nil, fmt.Errorf("empty bracket expression")
	}
	if strings.HasPrefix(classBody, "!") || strings.HasPrefix(classBody, "^") {
		return nil, fmt.Errorf("negated bracket expressions are not supported: [%s]", classBody)
	}

	items := make([]string, 0)
	for i := 0; i < len(classBody); i++ {
		ch := classBody[i]
		if i+2 < len(classBody) && classBody[i+1] == '-' {
			end := classBody[i+2]
			if ch > end {
				return nil, fmt.Errorf("invalid descending range %q", classBody[i:i+3])
			}
			for c := ch; c <= end; c++ {
				items = append(items, string(c))
				if len(items) > maxExpandedPathVariants {
					return nil, fmt.Errorf("bracket expansion too large (>%d)", maxExpandedPathVariants)
				}
			}
			i += 2
			continue
		}
		items = append(items, string(ch))
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("empty bracket expression")
	}
	return items, nil
}

var (
	handlerTemplateRefRe = regexp.MustCompile(`\$\{\s*([A-Za-z0-9_.-]+)\s*\}`)
	ipv4TemplateRefRe    = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}`)
)

func resolveTemplates(cfg *Config) error {
	if cfg == nil {
		return nil
	}

	ipv4Templates := map[string][]string{}
	handlerTemplates := map[string]string{}
	if cfg.Templates != nil {
		ipv4Templates = cfg.Templates.IPv4
		handlerTemplates = cfg.Templates.Handler
	}

	if err := validateTemplateNames(ipv4Templates, "templates.ipv4"); err != nil {
		return err
	}
	if err := validateTemplateNames(handlerTemplates, "templates.handler"); err != nil {
		return err
	}
	for _, reserved := range []string{"path", "false", "true"} {
		if _, ok := handlerTemplates[reserved]; ok {
			return fmt.Errorf("templates.handler template name %q is reserved", reserved)
		}
	}

	for i := range cfg.Routes {
		r := &cfg.Routes[i]
		routePathTemplate := routePathTemplateValue(r.Path)

		resolvedHandler, err := resolveHandlerTemplateRefs(r.Handler, handlerTemplates, routePathTemplate)
		if err != nil {
			return fmt.Errorf("route path=%q handler template expansion failed: %w", strings.TrimSpace(r.Path), err)
		}
		r.Handler = resolvedHandler

		if r.Websocket != nil && !r.Websocket.disabled && r.Websocket.url != "" {
			resolved, wsErr := resolveHandlerTemplateRefs(r.Websocket.url, handlerTemplates, routePathTemplate)
			if wsErr != nil {
				return fmt.Errorf("route path=%q websocket template expansion failed: %w", strings.TrimSpace(r.Path), wsErr)
			}
			r.Websocket.url = resolved
		}

		resolvedIPv4, err := resolveIPv4TemplateRefs(r.AllowedIPv4, ipv4Templates)
		if err != nil {
			return fmt.Errorf("route path=%q allowed_ipv4 template expansion failed: %w", strings.TrimSpace(r.Path), err)
		}
		r.AllowedIPv4 = resolvedIPv4
	}

	return nil
}

func routePathTemplateValue(routePath string) string {
	trimmed := strings.TrimSpace(routePath)
	if trimmed == "" || trimmed == "/" {
		return ""
	}
	return strings.TrimPrefix(trimmed, "/")
}

func validateTemplateNames[T any](m map[string]T, section string) error {
	for name := range m {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("%s template name must not be empty", section)
		}
		if !templateRefNameOK(name) {
			return fmt.Errorf("%s template name %q contains unsupported characters", section, name)
		}
	}
	return nil
}

func templateRefNameOK(name string) bool {
	for _, ch := range name {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
			continue
		}
		return false
	}
	return true
}

func resolveHandlerTemplateRefs(handler string, templates map[string]string, routePathValue string) (string, error) {
	raw := strings.TrimSpace(handler)
	if raw == "" {
		return handler, nil
	}

	// Shorthand: if handler exactly matches a template name, expand it as
	// <template>/<path> where <path> omits the leading '/'.
	if base, ok := templates[raw]; ok {
		return appendPathSuffix(base, routePathValue), nil
	}

	missing := make([]string, 0)
	resolved := handlerTemplateRefRe.ReplaceAllStringFunc(raw, func(match string) string {
		parts := handlerTemplateRefRe.FindStringSubmatch(match)
		if len(parts) != 2 {
			return match
		}
		name := parts[1]
		if name == "path" {
			return routePathValue
		}
		value, ok := templates[name]
		if !ok {
			missing = append(missing, name)
			return match
		}
		return value
	})

	if len(missing) > 0 {
		sort.Strings(missing)
		return "", fmt.Errorf("unknown handler template(s): %s", strings.Join(uniqueStrings(missing), ", "))
	}

	return resolved, nil
}

func appendPathSuffix(base, pathSuffix string) string {
	base = strings.TrimSpace(base)
	if pathSuffix == "" {
		return base
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(pathSuffix, "/")
}

func resolveIPv4TemplateRefs(entries []string, templates map[string][]string) ([]string, error) {
	if len(entries) == 0 {
		return entries, nil
	}

	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		name, ok := parseTemplateRef(entry)
		if !ok {
			bare := strings.TrimSpace(entry)
			if _, exists := templates[bare]; exists {
				name = bare
				ok = true
			}
		}
		if !ok {
			out = append(out, entry)
			continue
		}
		values, exists := templates[name]
		if !exists {
			return nil, fmt.Errorf("unknown ipv4 template %q", name)
		}
		if len(values) == 0 {
			return nil, fmt.Errorf("ipv4 template %q is empty", name)
		}
		out = append(out, values...)
	}
	return out, nil
}

func parseTemplateRef(value string) (string, bool) {
	trimmed := strings.TrimSpace(value)
	m := ipv4TemplateRefRe.FindStringSubmatch(trimmed)
	if len(m) != 2 {
		return "", false
	}
	if m[0] != trimmed {
		return "", false
	}
	return m[1], true
}

func uniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	last := ""
	for i, s := range in {
		if i == 0 || s != last {
			out = append(out, s)
		}
		last = s
	}
	return out
}

// normalizeYAMLValue converts YAML-decoded maps into JSON-compatible map[string]any values.
func normalizeYAMLValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeYAMLValue(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[fmt.Sprint(k)] = normalizeYAMLValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeYAMLValue(item)
		}
		return out
	default:
		return v
	}
}

// Validate checks that the configuration contains valid route definitions.
func Validate(cfg *Config) error {
	if len(cfg.Routes) == 0 {
		return fmt.Errorf("config must contain at least one route")
	}

	var targets server.RouteTargets
	for i := range cfg.Routes {
		r := &cfg.Routes[i]
		if err := validateRoute(r); err != nil {
			return err
		}
		if err := targets.Add(r.Path, strings.TrimSpace(r.Handler) != "", strings.TrimSpace(r.Redirect) != ""); err != nil {
			return fmt.Errorf("route %d: %w", i+1, err)
		}
	}
	return nil
}

func validateRoute(r *Route) error {
	prefix := strings.TrimSpace(r.Path)
	if prefix == "" {
		prefix = "/"
	}
	if !strings.HasPrefix(prefix, "/") {
		return fmt.Errorf("path must begin with '/': %q", prefix)
	}

	handlerRaw := strings.TrimSpace(r.Handler)
	redirectRaw := strings.TrimSpace(r.Redirect)
	hasHandler := handlerRaw != ""
	hasRedirect := redirectRaw != ""
	if !hasHandler && !hasRedirect {
		return fmt.Errorf("either handler or redirect must be set for path %q", prefix)
	}

	scheme, err := validateHandlerURL(prefix, r.Handler, handlerRaw)
	if err != nil {
		return err
	}
	if hasRedirect {
		if err := validateRouteRedirect(r, prefix, redirectRaw); err != nil {
			return err
		}
	}

	if err := validateAllowedIPv4(r.AllowedIPv4, prefix); err != nil {
		return err
	}

	redirectOnly := !hasHandler
	if err := validateRouteTLS(r, prefix, scheme, redirectOnly); err != nil {
		return err
	}
	if r.Browse && scheme != "file" {
		return fmt.Errorf("browse is supported only for file handlers for path %q", prefix)
	}
	if r.AbortiveClose && scheme == "file" {
		return fmt.Errorf("abortive_close is not supported for file handlers for path %q", prefix)
	}
	if err := validateRouteRewrites(r, prefix, scheme, redirectOnly); err != nil {
		return err
	}
	return validateRouteWebsocket(r.Websocket, prefix, scheme)
}

func validateHandlerURL(prefix, raw, trimmed string) (string, error) {
	if trimmed == "" {
		return "", nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" {
		return "", fmt.Errorf("invalid handler for path %q: %q", prefix, raw)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "file":
		host := strings.TrimSpace(u.Host)
		if host != "" && host != "localhost" {
			return "", fmt.Errorf("file handler host must be empty or localhost for path %q: %q", prefix, raw)
		}
		if strings.TrimSpace(u.Path) == "" || !filepath.IsAbs(u.Path) {
			return "", fmt.Errorf("file handler path must be absolute for path %q: %q", prefix, raw)
		}
	case "http", "https", "ws", "wss":
		if strings.TrimSpace(u.Host) == "" {
			return "", fmt.Errorf("invalid handler for path %q: %q", prefix, raw)
		}
	default:
		return "", fmt.Errorf("invalid handler scheme for path %q: %q", prefix, raw)
	}
	return scheme, nil
}

func validateRouteRedirect(r *Route, prefix, trimmed string) error {
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid redirect for path %q: %q", prefix, r.Redirect)
	}
	hasOrigin := u.Scheme != "" && u.Host != ""
	isRelative := u.Scheme == "" && u.Host == "" && strings.TrimSpace(u.Path) != ""
	if !hasOrigin && !isRelative {
		return fmt.Errorf("invalid redirect for path %q: %q", prefix, r.Redirect)
	}
	if r.AbortiveClose && strings.TrimSpace(r.Handler) == "" {
		return fmt.Errorf("abortive_close cannot be used with redirect for path %q", prefix)
	}
	return nil
}

func validateRouteTLS(r *Route, prefix, scheme string, hasRedirect bool) error {
	if err := validateTrustedCA(r.TrustedCA, prefix, scheme, hasRedirect); err != nil {
		return err
	}
	if !r.Insecure {
		return nil
	}
	if hasRedirect {
		return fmt.Errorf("insecure cannot be used with redirect for path %q", prefix)
	}
	if scheme != "https" && scheme != "wss" {
		return fmt.Errorf("insecure is supported only for https and wss handlers for path %q", prefix)
	}
	if r.TrustedCA != nil {
		return fmt.Errorf("insecure cannot be combined with trusted_ca for path %q", prefix)
	}
	return nil
}

func validateTrustedCA(ca *TrustedCA, prefix, scheme string, hasRedirect bool) error {
	if ca == nil {
		return nil
	}
	if hasRedirect {
		return fmt.Errorf("trusted_ca cannot be used with redirect for path %q", prefix)
	}
	caName := strings.TrimSpace(ca.Name)
	if caName == "" {
		return fmt.Errorf("trusted_ca.name is required for path %q", prefix)
	}
	if !isTrustedCAName(caName) {
		return fmt.Errorf("trusted_ca.name must contain only letters, digits, dot, dash, or underscore for path %q: %q", prefix, caName)
	}
	if strings.TrimSpace(ca.CertPath) == "" {
		return fmt.Errorf("trusted_ca.cert_path is required for path %q", prefix)
	}
	if scheme != "https" && scheme != "wss" {
		return fmt.Errorf("trusted_ca is supported only for https and wss handlers for path %q", prefix)
	}
	return nil
}

func validateRouteRewrites(r *Route, prefix, scheme string, hasRedirect bool) error {
	if r.RewriteBaseHref != nil {
		if hasRedirect {
			return fmt.Errorf("rewrite_base_href cannot be used with redirect for path %q", prefix)
		}
		if scheme == "file" {
			return fmt.Errorf("rewrite_base_href is not supported for file handlers for path %q", prefix)
		}
	}

	if err := validateRewriteLocation(r.RewriteLocation, prefix, scheme, hasRedirect); err != nil {
		return err
	}

	rewriteHost := strings.TrimSpace(r.RewriteHost)
	if rewriteHost == "" {
		return nil
	}
	if hasRedirect {
		return fmt.Errorf("rewrite_host requires handler for path %q", prefix)
	}
	if scheme == "file" {
		return fmt.Errorf("rewrite_host is not supported for file handlers for path %q", prefix)
	}
	if strings.Contains(rewriteHost, "/") || strings.Contains(rewriteHost, "\\") {
		return fmt.Errorf("rewrite_host must be a host header value without path separators for path %q", prefix)
	}
	if strings.HasSuffix(rewriteHost, ":") {
		return fmt.Errorf("rewrite_host must not end with ':' for path %q", prefix)
	}
	return nil
}

func validateRewriteLocation(rewrite *RewriteLocation, prefix, scheme string, hasRedirect bool) error {
	if rewrite == nil {
		return nil
	}
	if hasRedirect {
		return fmt.Errorf("rewrite_location cannot be used with redirect for path %q", prefix)
	}
	if scheme == "file" {
		return fmt.Errorf("rewrite_location is not supported for file handlers for path %q", prefix)
	}
	match := strings.TrimSpace(rewrite.Match)
	if match == "" {
		return fmt.Errorf("rewrite_location.match is required for path %q", prefix)
	}
	if _, err := regexp.Compile(normalizeRegexPattern(match)); err != nil {
		return fmt.Errorf("invalid rewrite_location.match regex for path %q: %w", prefix, err)
	}
	return nil
}

func validateRouteWebsocket(ws *WebsocketValue, prefix, scheme string) error {
	if ws == nil || ws.disabled || ws.url == "" {
		return nil
	}
	if scheme == "" {
		return fmt.Errorf("websocket requires handler for path %q", prefix)
	}
	if scheme == "file" {
		return fmt.Errorf("websocket is not supported for file handlers for path %q", prefix)
	}
	wu, err := url.Parse(ws.url)
	if err != nil || wu.Scheme == "" {
		return fmt.Errorf("invalid websocket for path %q: %q", prefix, ws.url)
	}
	switch strings.ToLower(strings.TrimSpace(wu.Scheme)) {
	case "http", "https", "ws", "wss":
	default:
		return fmt.Errorf("invalid websocket scheme for path %q (must be ws, wss, http, or https): %q", prefix, ws.url)
	}
	if strings.TrimSpace(wu.Host) == "" {
		return fmt.Errorf("invalid websocket for path %q: missing host in %q", prefix, ws.url)
	}
	return nil
}

func validateAllowedIPv4(entries []string, prefix string) error {
	for _, raw := range entries {
		if err := validateAllowedIPv4Entry(raw); err != nil {
			return fmt.Errorf("invalid allowed_ipv4 for path %q: %w", prefix, err)
		}
	}
	return nil
}

func validateAllowedIPv4Entry(raw string) error {
	value := strings.TrimSpace(raw)
	if value == "" {
		return fmt.Errorf("entry must not be empty")
	}

	if strings.Contains(value, "-") {
		parts := strings.SplitN(value, "-", 2)
		if len(parts) != 2 {
			return fmt.Errorf("invalid range %q", value)
		}
		start, err := parseIPv4Address(parts[0])
		if err != nil {
			return fmt.Errorf("invalid range start in %q: %w", value, err)
		}
		end, err := parseIPv4Address(parts[1])
		if err != nil {
			return fmt.Errorf("invalid range end in %q: %w", value, err)
		}
		if ipv4ToUint32(start) > ipv4ToUint32(end) {
			return fmt.Errorf("range start is greater than range end in %q", value)
		}
		return nil
	}

	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return fmt.Errorf("invalid CIDR %q", value)
		}
		if !prefix.Addr().Is4() {
			return fmt.Errorf("CIDR must be IPv4: %q", value)
		}
		return nil
	}

	if _, err := parseIPv4Address(value); err != nil {
		return fmt.Errorf("invalid IPv4 address %q", value)
	}
	return nil
}

func normalizeRegexPattern(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 2 && strings.HasPrefix(trimmed, "/") && strings.HasSuffix(trimmed, "/") {
		return trimmed[1 : len(trimmed)-1]
	}
	return trimmed
}

func parseIPv4Address(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse IPv4 address %q: %w", raw, err)
	}
	if !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("must be IPv4")
	}
	return addr, nil
}

func ipv4ToUint32(addr netip.Addr) uint32 {
	b := addr.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func translateAllowedIPv4(entries []string) ([]server.IPv4Range, error) {
	if len(entries) == 0 {
		return nil, nil
	}

	ranges := make([]server.IPv4Range, 0, len(entries))
	for _, raw := range entries {
		value := strings.TrimSpace(raw)
		if value == "" {
			return nil, fmt.Errorf("entry must not be empty")
		}

		if strings.Contains(value, "-") {
			parts := strings.SplitN(value, "-", 2)
			start, err := parseIPv4Address(parts[0])
			if err != nil {
				return nil, fmt.Errorf("invalid range start in %q: %w", value, err)
			}
			end, err := parseIPv4Address(parts[1])
			if err != nil {
				return nil, fmt.Errorf("invalid range end in %q: %w", value, err)
			}
			ranges = append(ranges, server.IPv4Range{Start: ipv4ToUint32(start), End: ipv4ToUint32(end)})
			continue
		}

		if strings.Contains(value, "/") {
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q", value)
			}
			if !prefix.Addr().Is4() {
				return nil, fmt.Errorf("CIDR must be IPv4: %q", value)
			}
			masked := prefix.Masked()
			start := ipv4ToUint32(masked.Addr())
			bits := masked.Bits()
			hostMask := uint32(0)
			if bits >= 0 && bits < 32 {
				hostMask = (1 << uint(32-bits)) - 1
			}
			ranges = append(ranges, server.IPv4Range{Start: start, End: start | hostMask})
			continue
		}

		addr, err := parseIPv4Address(value)
		if err != nil {
			return nil, fmt.Errorf("invalid IPv4 address %q", value)
		}
		value32 := ipv4ToUint32(addr)
		ranges = append(ranges, server.IPv4Range{Start: value32, End: value32})
	}

	return ranges, nil
}

func isTrustedCAName(name string) bool {
	for _, ch := range name {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '_' {
			continue
		}
		return false
	}
	return true
}

// PrettyYAML renders the configuration back to normalized YAML.
func PrettyYAML(cfg *Config) (string, error) {
	pretty, err := yaml.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("marshal yaml config: %w", err)
	}
	return string(pretty), nil
}

// ColorizeYAML applies ANSI color to YAML output when enabled.
func ColorizeYAML(in string, useColor bool) string {
	if !useColor {
		return in
	}

	const (
		colorReset   = "\033[0m"
		colorCyan    = "\033[36m"
		colorYellow  = "\033[33m"
		colorGreen   = "\033[32m"
		colorMagenta = "\033[35m"
	)

	keyRe := regexp.MustCompile(`^(\s*)([a-zA-Z0-9_\-]+):(\s*)(.*)$`)
	numBoolNullRe := regexp.MustCompile(`^(-?[0-9][0-9eE+\.-]*|true|false|null)$`)

	lines := strings.Split(in, "\n")
	for i, line := range lines {
		line = strings.ReplaceAll(line, "- ", colorCyan+"- "+colorReset)
		if m := keyRe.FindStringSubmatch(line); len(m) == 5 {
			val := strings.TrimSpace(m[4])
			coloredVal := m[4]
			switch {
			case strings.HasPrefix(val, "\"") && strings.HasSuffix(val, "\""):
				coloredVal = m[3] + colorGreen + strings.TrimPrefix(m[4], m[3]) + colorReset
			case numBoolNullRe.MatchString(val):
				coloredVal = m[3] + colorMagenta + strings.TrimPrefix(m[4], m[3]) + colorReset
			case val != "":
				coloredVal = m[3] + colorGreen + strings.TrimPrefix(m[4], m[3]) + colorReset
			}
			line = m[1] + colorYellow + m[2] + colorReset + ":" + coloredVal
		}
		lines[i] = line
	}
	return strings.Join(lines, "\n")
}
