# webd

## Objectives

- Provide a minimal Go HTTPS reverse proxy daemon for Linux hosts.
- Serve both HTTP (`:80`) and HTTPS (`:443`) with configured TLS material.
- Support zero-downtime reload of TLS cert/key and route config via `SIGHUP`.
- Split binaries by responsibility:
  - `webd` for the HTTP(S) data-plane server.
  - `webctl` for control-plane operations (`reload`, `reload-timer`, `check`, `setup`, `letsencrypt`, `letsencrypt-timer`).

## Usage

Build a local binary:

```sh
mkdir -p ./bin

CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webd ./cmd/webd

CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webctl ./cmd/webctl
```

Run the proxy server:

```sh
./bin/webd
```

Reload config + TLS on a running process:

```sh
./bin/webctl reload
```

By default, `webctl reload` only signals `webd` when staged runtime outputs under `/run/webd` actually changed.
Use `./bin/webctl reload --force` (or `-f`) to send `SIGHUP` even when nothing changed.
Use `./bin/webctl reload --only-local-tls` to compare and stage only local TLS cert/key files, skipping config and handler trust-material updates.

Manage an automated local TLS refresh timer (root required for add/modify/delete):

```sh
sudo ./bin/webctl reload-timer add --interval 1d
./bin/webctl reload-timer show
sudo ./bin/webctl reload-timer modify --interval 12h
sudo ./bin/webctl reload-timer delete
```

The timer name is `webd-local-tls-update.timer` and it runs `webctl reload --only-local-tls` as root on the configured interval.

Validate and pretty-print config:

```sh
./bin/webctl check --config /etc/webd/config.yaml
```

Host setup (root required):

```sh
sudo ./bin/webctl setup
```

Generate shell completion (hidden command; useful for package/integration scripts):

```sh
./bin/webctl completion bash
./bin/webctl completion tcsh
```

`webctl setup` also refreshes system shell completion files for `webctl` (bash, zsh, fish, tcsh) so the OS has the current command set.
It also installs root profile snippets so `/opt/webd/current/sbin` (the installed `webctl` subdir) is in root's `PATH`.

Request and deploy a Let's Encrypt certificate (root required):

```sh
sudo ./bin/webctl letsencrypt --host example.com --email admin@example.com
```

Manage automated Let's Encrypt renewal checks (root required for add/modify/delete):

```sh
sudo ./bin/webctl letsencrypt-timer add --host example.com --email admin@example.com
./bin/webctl letsencrypt-timer list
sudo ./bin/webctl letsencrypt-timer modify --interval 1w --renew-before 14d
sudo ./bin/webctl letsencrypt-timer delete
```

The timer name is `webd-letsencrypt-renew.timer` and it runs a periodic certificate-validity check.
If the remaining validity is at or below the configured threshold, it triggers `webctl letsencrypt` with the stored timer settings.

## Configuration

Default config path: `/etc/webd/config.yaml`

Example (`config.example.yaml`):

```yaml
routes:
  - path: /api/
    handler: http://127.0.0.1:8080/api/v1/
    allowed_ipv4:
      - 127.0.0.1
      - 10.0.0.0/8
      - 192.0.2.10-192.0.2.50
  - path: /internal/
    handler: https://api.internal.example.com/v1/
    trusted_ca:
      name: internal-api
      cert_path: /etc/pki/ca-trust/source/anchors/internal-api.crt
  - path: /websocket/
    handler: wss://server.eu.example.com:9000/websocket/
  - path: /static/
    handler: file:///var/www/static
    browse: true
  - path: /legacy/
    redirect: https://www.example.com/new-home/
  - path: /
    handler: http://127.0.0.1:3000
```

Rules:

- `routes` must contain at least one entry.
- `path` must begin with `/` (empty is treated as `/`).
- `path` supports finite shell-style expansion with bracket classes and brace lists (for example `/proj[23]/{admin,design}`).
- A globbed `path` is expanded by `webctl reload` into multiple concrete route entries before runtime JSON generation.
- Each route must set `handler`, `redirect`, or both. A normalized path can have at most one handler and one redirect, either in one entry or in two entries in any order. Duplicate targets of the same kind are rejected, including after glob expansion.
- `handler` must resolve to a valid absolute URL (template placeholders are expanded first).
- `redirect` accepts a relative path or an absolute URL and returns `301 Moved Permanently`. A redirect without a paired handler applies to the path and its descendants. When paired with a handler, only the exact path redirects (ignoring trailing `/`); descendants use the handler unless a more specific route matches. For a pair at `/`, only `/` redirects.
- Options such as `browse`, `websocket`, and rewrite settings apply only to the handler. `allowed_ipv4` applies to both targets when they share an entry; separate entries can specify separate allow-lists.
- Non-ACME HTTP requests are permanently redirected (`301`) to the equivalent `https://` URL.
- ACME challenge requests under `/.well-known/acme-challenge/` are served over HTTP without redirect.
- Supported handler schemes are `http`, `https`, `ws`, `wss`, and `file`.
- Handler URLs without an explicit port derive defaults: `http` and `ws` handlers default to port 80; `https` and `wss` handlers default to port 443.
- For `file://` handlers, the path must be absolute and local.
- For directory paths, `webd` attempts to serve `index.html` first.
- If `browse: true` is set on a `file://` route and no `index.html` is present for a requested directory path, `webd` returns an HTML directory listing (subdirs/files, size, modtime).
- `browse` is supported only for `file://` handlers.
- `allowed_ipv4` is optional and can include IPv4 addresses, IPv4 ranges (`start-end`), and IPv4 CIDRs.
- If a request matches a route prefix with `allowed_ipv4` and the client IPv4 is not in the allow-list, `webd` returns `403 Forbidden` for that route.
- `trusted_ca` is optional and supported only for `https` and `wss` handlers.
- If `trusted_ca` is omitted for an `https` or `wss` handler, `webctl reload` probes the endpoint, verifies it against the OS trust store, and auto-stages a pinned CA bundle (issuing CA and, when present in the system trust store, its root CA) into `/run/webd`.
- `insecure` is optional and supported only for `https` and `wss` handlers.
- If `insecure: true` is set, `webctl reload` fetches the endpoint’s current leaf certificate and pins that exact certificate for the route/handler.
- `insecure: true` does not disable TLS verification; `webd` still checks hostname, certificate validity period, and exact leaf-cert match.
- `abortive_close` is optional and supported only for proxy handlers (`http`, `https`, `ws`, `wss`).
- If `abortive_close: true` is set, backend sockets for the route use abortive close (RST) instead of graceful FIN when closed.
- `abortive_close` cannot be used on redirect-only entries or with `file://` handlers.
- For self-signed certificates, `webctl reload` accepts single-cert bundles; multi-certificate bundles must be ordered (leaf, intermediates, root) per X.509 chain standards.
- When verifying a loopback IP backend (127.0.0.1 or ::1) with TLS, if hostname verification fails, `webd` retries against `localhost`, allowing local backends with `localhost`-signed certificates to function.
- `insecure` cannot be used with `trusted_ca`.
- `trusted_ca` cannot be used on redirect-only entries.
- `trusted_ca.name` may contain only letters, digits, `.`, `_`, and `-`.
- `trusted_ca.cert_path` must point to a PEM CA bundle that `webctl reload` can read.
- `rewrite_location` is optional and supported only for proxy handlers (http, https, ws, wss).
- `rewrite_location.match` is a required regex pattern (forward-slash-delimited, e.g., `/^http:/^https:/`) used to match Location header values.
- `rewrite_location.replace` is a required replacement string (supports regex backreferences) applied when `match` succeeds.
- By default, all proxy handler Location headers are rewritten to HTTPS and the frontend request host, overriding backend redirects. Custom `rewrite_location` patterns are applied after this normalization.
- `rewrite_base_href` is optional (boolean, default `true`) and supported only for proxy handlers.
- When `rewrite_base_href: true` (default), `webd` injects or updates the HTML `<base href>` tag in the response document `<head>` to match the frontend route path plus handler subpath, ensuring relative links work correctly in proxied content.
- Set `rewrite_base_href: false` to disable automatic base href rewriting for a specific route.
- Rewriting applies only to full, unencoded HTML responses up to 1 MiB. Larger bodies stream unchanged. When the length is unknown, `webd` reads at most 1 MiB plus one byte before deciding whether to rewrite or stream.
- The longest matching path wins at a segment boundary: `/api` matches `/api` and `/api/items`, but not `/apiculture`. Empty and slash-only route paths mean `/`; trailing slashes are ignored when matching and checking duplicates.

YAML templates (resolved by `webctl reload` before writing runtime JSON):

- Optional top-level `templates` supports `ipv4` and `handler` subsections.
- `templates.ipv4.<name>` is a list of allowed IPv4 entries (IPv4, CIDR, or range).
- `templates.handler.<name>` is a single string value (typically a handler URL prefix).
- `templates.handler.path` is reserved and not allowed.
- Handler references can appear inline, for example `handler: "${svn}/design"`.
- If `handler` exactly matches a handler-template name, it is treated as shorthand for `${template}/${path}`.
- Example shorthand: `path: /proj2` with `handler: svn` becomes `http://svn-srv.local/proj2` when `templates.handler.svn: http://svn-srv.local`.
- `${path}` is a built-in handler placeholder that expands to the current route path without the leading slash.
- Example: route `path: /api` with `handler: "http://backend.local/${path}"` expands to `http://backend.local/api`.
- IPv4 template references under `allowed_ipv4` can use either a bare template name (recommended) or `{{name}}`, for example `- global` or `- "{{global}}"`.
- Runtime `/run/webd/config.json` is always fully resolved and contains no template placeholders.

Config examples:

Route path glob expansion (one YAML route expanded to multiple concrete paths):

```yaml
routes:
  - path: /proj[23]/{admin,design}
    handler: http://backend.local/${path}
```

This expands to route paths:

- `/proj2/admin`
- `/proj2/design`
- `/proj3/admin`
- `/proj3/design`

Handler template with inline path suffix:

```yaml
templates:
  handler:
    svn: http://svn-srv.example.com/proj1

routes:
  - path: /design/
    handler: "${svn}/design"

  - path: /
    handler: http://127.0.0.1:3000
```

Handler template shorthand (`handler: <template-name>`):

```yaml
templates:
  handler:
    svn: http://svn-srv.local

routes:
  - path: /proj2
    handler: svn

  - path: /
    handler: http://127.0.0.1:3000
```

The shorthand expands `handler: svn` to `handler: "${svn}/${path}"`.

Built-in `${path}` placeholder in handler:

```yaml
routes:
  - path: /api
    handler: http://backend.local/${path}

  - path: /v2/resources/
    handler: http://backend.local/${path}
```

IPv4 template reused across multiple routes:

```yaml
templates:
  ipv4:
    global:
      - 127.0.0.1
      - 10.0.0.0/8
      - 192.0.2.10-192.0.2.50

routes:
  - path: /admin/
    handler: http://127.0.0.1:9000/
    allowed_ipv4:
      - global

  - path: /metrics/
    handler: http://127.0.0.1:9100/
    allowed_ipv4:
      - global

  - path: /
    handler: http://127.0.0.1:3000
```

Simple catch-all route:

```yaml
routes:
  - path: /
    handler: http://127.0.0.1:3000
```

Specific API route plus fallback frontend:

```yaml
routes:
  - path: /api/
    handler: http://127.0.0.1:8080/api/v1/

  - path: /
    handler: http://127.0.0.1:3000
```

HTTPS handler with a pinned trusted CA bundle:

```yaml
routes:
  - path: /internal/
    handler: https://api.internal.example.com/v1/
    trusted_ca:
      name: internal-api
      cert_path: /etc/pki/ca-trust/source/anchors/internal-api.crt

  - path: /
    handler: http://127.0.0.1:3000
```

WebSocket handler over TLS:

```yaml
routes:
  - path: /websocket/
    handler: wss://server.eu.example.com:9000/websocket/

  - path: /
    handler: http://127.0.0.1:3000
```

WebSocket handler with a pinned trusted CA bundle:

```yaml
routes:
  - path: /websocket/
    handler: wss://server.eu.example.com:9000/websocket/
    trusted_ca:
      name: server-ws
      cert_path: /etc/pki/ca-trust/source/anchors/server-ws.crt

  - path: /
    handler: http://127.0.0.1:3000
```

HTTPS handler with endpoint-certificate pinning:

```yaml
routes:
  - path: /selfsigned/
    handler: https://selfsigned.internal.example.com/
    insecure: true

  - path: /
    handler: http://127.0.0.1:3000
```

Local file handler with directory browsing:

```yaml
routes:
  - path: /static/
    handler: file:///var/www/static
    browse: true

  - path: /
    handler: http://127.0.0.1:3000
```

Restrict a route to localhost and an internal subnet:

```yaml
routes:
  - path: /admin/
    handler: http://127.0.0.1:9000/
    allowed_ipv4:
      - 127.0.0.1
      - 10.0.0.0/8

  - path: /
    handler: http://127.0.0.1:3000
```

Restrict a route to explicit IPv4 addresses and a range:

```yaml
routes:
  - path: /url-sub-path/
    handler: http://127.0.0.1:9100/
    allowed_ipv4:
      - 198.51.100.10
      - 198.51.100.11
      - 198.51.100.20-198.51.100.30

  - path: /
    handler: http://127.0.0.1:3000
```

Enable abortive close (RST) for backend connections on a route:

```yaml
routes:
  - path: /ws/
    handler: ws://127.0.0.1:3334/
    abortive_close: true

  - path: /
    handler: http://127.0.0.1:3000
```

Custom Location header rewriting (regex):

```yaml
routes:
  - path: /api/
    handler: http://api-backend.internal:8080/api/
    rewrite_location:
      match: /^(https?:)\/\/[^\/]+(.*)$/$1\/\/api-public.example.com$2/
      replace: $1//api-public.example.com$2

  - path: /
    handler: http://127.0.0.1:3000
```

Disable automatic HTML base href rewriting:

```yaml
routes:
  - path: /docs/
    handler: http://docs.internal:8000/
    rewrite_base_href: false

  - path: /
    handler: http://127.0.0.1:3000
```

Proxy route with loopback backend (TLS with localhost certificate):

```yaml
routes:
  - path: /internal-api/
    handler: https://127.0.0.1:9443/api/
    insecure: true

  - path: /
    handler: http://127.0.0.1:3000
```

Permanent redirect route:

```yaml
routes:
  - path: /old-docs/
    redirect: https://docs.example.com/new-location/

  - path: /
    handler: http://127.0.0.1:3000
```

TLS notes:

- `--tls-cert` should contain the server certificate chain PEM bundle.
- Bundle order should be leaf cert first, then intermediates.
- `--tls-key` is the private key PEM.

## Let's Encrypt

`webctl letsencrypt` uses ACME HTTP-01 and expects `webd` to be reachable on port 80 for the requested host.

Prerequisites:

- Public DNS for `--host` must point to this machine.
- Port `80/tcp` must be reachable from the internet.
- `webd` must be running during validation.
- Run as root so `webctl` can write cert/key files and deploy runtime artifacts.

How it works:

- `webctl` stages HTTP-01 token files under `/run/webd/acme-challenge/`.
- `webd` serves `/.well-known/acme-challenge/<token>` directly from its chroot jail path `/acme-challenge/<token>`.
- After issuance, `webctl` writes the certificate chain PEM and key to local filesystem paths.
- If `--cert-path` and `--key-path` are both omitted, `webctl` stores cert/key in date-versioned FQDN paths:
  - cert: `/etc/pki/tls/certs/<FQDN>/<YYYY-MM-DD>/<FQDN>.crt`
  - key: `/etc/pki/tls/private/<FQDN>/<YYYY-MM-DD>/<FQDN>.key`
- In the default path mode, `webctl` also maintains symlinks for stable access and compatibility:
  - `/etc/pki/tls/{certs,private}/<FQDN>/current -> <YYYY-MM-DD>`
  - `/etc/pki/tls/{certs,private}/self -> <FQDN>`
  - `/etc/pki/tls/certs/self.crt -> self/current/<FQDN>.crt`
  - `/etc/pki/tls/private/self.key -> self/current/<FQDN>.key`
  - `/etc/pki/tls/certs/<FQDN>.crt -> self.crt`
  - `/etc/pki/tls/private/<FQDN>.key -> self.key`
  - `/etc/pki/tls/certs/<SHORTNAME>.crt -> self.crt`
  - `/etc/pki/tls/private/<SHORTNAME>.key -> self.key`
- By default, `webctl` immediately deploys the new cert/key to `webd` through the existing reload workflow.

Examples:

```sh
# Request for local hostname (if publicly resolvable), then deploy
sudo ./bin/webctl letsencrypt --email admin@example.com

# Request for explicit host, save to custom paths, then deploy
sudo ./bin/webctl letsencrypt \
  --host example.com \
  --email admin@example.com \
  --cert-path /etc/pki/tls/certs/example.com.crt \
  --key-path /etc/pki/tls/private/example.com.key

# Request only (no deploy)
sudo ./bin/webctl letsencrypt --host example.com --deploy=false
```

### Automated Renewal (`letsencrypt-timer`)

`webctl letsencrypt-timer` manages a systemd timer that checks certificate validity and renews only when needed.

Subcommands:

- `add`: install config + systemd service/timer and enable the timer.
- `list`: print configured values and current systemd timer status.
- `modify`: update configuration and restart the timer.
- `delete`: disable/remove timer, service, and timer config file.

Defaults:

- `--interval 1d`
- `--renew-before 10d`
- Timer config file: `/etc/webd/letsencrypt-timer.json`

Duration formats for `--interval` and `--renew-before`:

- Supports `s`, `min`, `h`, `d`, `w`, `m`.
- Examples: `12h`, `10d`, `1w`, `2m`, `30min`.
- In this command, `m` means month (30 days).
- A one-day interval uses the daily systemd calendar schedule and catches up a missed check when the timer next starts. Other intervals use elapsed time: the first check is scheduled one interval after activation, with no catch-up for time spent powered off. Reapply `letsencrypt-timer modify` to install the intended schedule on an older timer.

The timer validates its saved options before starting issuance. Custom certificate and key destinations must be supplied together and must be distinct. These paths are used by a root command: use administrator-controlled parent directories. The HTTP-01 challenge directory must be under `/run`. If webctl starts an inactive webd for issuance, it attempts to stop it on success or failure; it leaves an already active webd alone. A cleanup error is reported alongside any issuance error.

All `webctl letsencrypt` variables are configurable and stored by the timer:

- `--host`
- `--email`
- `--directory-url`
- `--challenge-dir`
- `--cert-path`
- `--key-path`
- `--deploy`
- `--no-postfix-acl`

Examples:

```sh
# Install with defaults (daily check, renew at <=10 days remaining)
sudo ./bin/webctl letsencrypt-timer add --host example.com --email admin@example.com

# Weekly checks, renew earlier
sudo ./bin/webctl letsencrypt-timer modify --interval 1w --renew-before 21d

# Every two months, renew when certificate has <=30 days left
sudo ./bin/webctl letsencrypt-timer modify --interval 2m --renew-before 30d

# Inspect configured state and next trigger
./bin/webctl letsencrypt-timer list
```

### Recovering from setup or timer errors

`webctl setup` and timer changes stage managed files before publishing or
removing them. If publication, removal, or systemd activation fails, webctl
attempts to restore the previous files and systemd state. Setup includes the
local account files in this rollback and preserves pre-existing accounts.

Each file replacement is atomic, but the operation as a whole is not a
transaction. A crash or power loss can leave a mixture of old and new files,
and directories created during setup can remain after a rollback. Run only one
setup or timer change at a time, and avoid changing local accounts during
setup. If rollback fails, preserve any backup paths
named in the error. Compare the on-disk files with the intended configuration
before restoring a backup; do not overwrite a newer operator change. After
restoring unit files, run `systemctl daemon-reload` and check `systemctl status`
and `systemctl is-enabled` before retrying.

## Implementation

Project layout:

- `cmd/webd/main.go`: data-plane daemon entrypoint.
- `cmd/webctl/main.go`: control-plane utility entrypoint.
- `internal/cli`: control-plane commands, config parsing, reload staging, setup.
- `internal/server`: runtime config model, proxy runtime, request logging, TLS/config SIGHUP reload.
- `internal/app`: defaults and shared option structs.

Runtime behavior highlights:

- Logging is sent to journal via syslog with separate categories:
  - `webd-error` for fatal/runtime errors
  - `webd-ops` for operational events (startup/load/reload/signal)
  - `webd-access` for per-request access entries
- `webctl` writes command results and help to stdout and errors to stderr. Commands that do not accept positional arguments reject extras. Help and successful commands exit with status 0; argument and command errors (including reported output write failures) exit with status 1.
- TLS cert/key and routes are reloaded in-process on `SIGHUP`.
- Route and certificate reloads are independent. If either fails, `webd` keeps the last working version of that item. At startup, a temporary self-signed certificate is used only if both configured TLS files are absent; an incomplete or invalid pair is a startup error.
- HTTP and HTTPS allow 10 seconds for inbound request headers and 90 seconds between requests on an idle HTTP keep-alive connection. Upstream dialing has a 30-second budget shared across configured addresses, and upstream response headers have a separate 30-second limit after the request is sent. These limits do not set a deadline on response bodies or an idle or lifetime limit on established WebSockets.
- On `SIGTERM`, `SIGINT`, or unexpected listener failure, `webd` stops both listeners, closes established WebSockets, and gives active HTTP requests up to 10 seconds to finish before closing remaining HTTP connections.
- Local file routes use the configured directory as their root for files, indexes, and listings. Relative symlinks may resolve within that root; absolute symlinks and links outside it are not followed. An unavailable or blocked index falls back to a directory listing when browsing is enabled, and to 404 otherwise.
- `webctl reload` resolves handler hostnames and writes runtime config with route `path` plus decomposed `handler` targets including `protocol`, `hostname`, `port`, `path`, and `ipv4_addresses`.
- `webctl reload` verifies each HTTPS handler against its configured local trusted CA bundle, extracts the validating intermediate/root certificates when possible, and stages them at `/run/webd/ca-<name>.crt`.
- During reload, if a backend TLS certificate fetch fails, the handler proceeds without the pinned CA (non-fatal), allowing configuration deployment even when backends are temporarily unreachable.
- `webd` loads only `/run/webd/config.json`, dials the staged IPv4 addresses directly, and does not perform DNS lookups for handler routing.
- `webd` uses a staged trusted CA bundle to verify an HTTPS handler when that handler declares `trusted_ca`, or when `webctl reload` auto-pins the handler CA chain for handlers without `trusted_ca`.
- Handler requests include standard proxy headers such as `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Port`, `X-Real-IP`, and `Forwarded`.
- `webd` discards incoming `Forwarded`, `X-Forwarded-*`, and `X-Real-IP` values before proxying. It generates a single hop using the direct connection peer, the incoming request authority, and the connection scheme. `rewrite_host` changes the upstream `Host`, not `X-Forwarded-Host`.
- Access logs and route IP allow-lists use the direct connection peer. If another proxy sits in front of `webd`, this is that proxy's address, not the original client's. There is no trusted-proxy override.
- The reverse proxy drops query parameters that Go cannot parse before forwarding the request. Valid query strings and configured upstream query parameters are still forwarded.
- For proxy handlers, `webd` performs automatic response rewriting:
  - Location headers are normalized to HTTPS + frontend request host (default behavior for all redirects).
  - Custom `rewrite_location` regex patterns are applied after normalization for multi-backend scenarios.
  - HTML `<base href>` tags are injected/updated in response documents (enabled by default, can opt-out with `rewrite_base_href: false`) to ensure relative links work with the proxied path.
- Proxy requests to loopback IP backends use the direct IPv4 address; if TLS hostname verification fails, `webd` retries against `localhost` to support local backends with localhost-signed certificates.
- `webd` accepts no flags/subcommands; control operations are in `webctl`.
- `webd` requires effective UID in the 500-999 range.
- `webd` fails fast if any required runtime file is unreadable.

Implementation call flow:

Server startup (`webd`):

1. `cmd/webd/main.go` initializes logging, rejects flags/subcommands, and checks the runtime EUID range.
2. The daemon builds `server.RunOptions` and calls `internal/server/run.go:Run` with a context canceled by `SIGINT` or `SIGTERM`.
3. `Run` loads runtime JSON, validates config, builds route handlers with `buildRouteProxies`, and starts both HTTP and HTTPS listeners.
4. The request router in `internal/server/handler.go` serves ACME challenge requests first, then applies global HTTP→HTTPS redirects for non-ACME cleartext requests, then evaluates configured routes.
5. Proxy routes use `httputil.ReverseProxy` with forwarded-header enrichment (`handleProxyForwardedHeaders`) and transport dialing over staged IPv4 addresses (`handleProxyTransport`) to avoid request-time DNS lookups.
6. `Run` installs `SIGHUP` handling to atomically reload runtime config/routes and refresh serving cert/key without full process restart.

Control-plane reload (`webctl reload`):

1. `cmd/webctl/main.go:main` invokes `internal/cli/args.go:ExecuteControl`.
2. `reload` staging in `internal/cli/reload.go:Run` requires root, validates runtime destination layout, and prepares `/run/webd` ownership/permissions.
3. Default mode stages runtime config + trust artifacts + local TLS cert/key, then signals running `webd` only when staged outputs changed (unless `--force`).
4. `--only-local-tls` mode stages only local cert/key artifacts and signals only when those changed (unless `--force`).
5. `--prepare-only` stages artifacts but does not signal running processes.

Control-plane setup (`webctl setup`):

1. Requires root and validates/creates service identity (`webd` user/group and `tlskey` membership).
2. Verifies source TLS materials and provisions `/etc/webd/config.yaml` if absent.
3. Installs versioned binaries under `/opt/webd/<version>/` and updates `/opt/webd/current`.
4. Refreshes system shell completions and root PATH snippets for `webctl`.
5. Writes/updates `/etc/systemd/system/webd.service` and runs `systemctl daemon-reload` when needed.

## systemd webd.service details

`webctl setup` manages a hardened systemd unit at `/etc/systemd/system/webd.service`.

What the service does:

- Runs `webd` as user/group `webd` (non-root service user).
- Uses `RuntimeDirectory=webd` so runtime artifacts live under `/run/webd`.
- Executes `ExecStartPre=+/opt/webd/current/sbin/webctl reload --prepare-only` as root to stage `/run/webd/config.json`, `/run/webd/tls.crt`, `/run/webd/tls.key`, and staged trusted CA files before daemon start.
- Starts `webd` via `ExecStart=/opt/webd/current/libexec/webd`.
- Supports in-place reload via `ExecReload=+/opt/webd/current/sbin/webctl reload`, which stages runtime artifacts then sends `SIGHUP`.

Security and isolation model:

- `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and `AmbientCapabilities=CAP_NET_BIND_SERVICE` allow low-port binding without running as root.
- `RootDirectory=/run/webd` plus bind mounts expose only required binaries/log sockets and keeps runtime file scope minimal.
- Additional hardening includes `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateDevices=true`, restricted namespaces/address families, and syscall filters.

Operational behavior:

- `Restart=on-failure` automatically restarts on crash.
- Memory limits are enforced with `MemoryMax` and `GOMEMLIMIT` derived from defaults in `internal/cli/defaults.go`.
- Setup is idempotent: rerunning `webctl setup` updates the unit only when content differs.

Useful commands:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now webd.service
sudo systemctl status webd.service
sudo systemctl reload webd.service
journalctl -u webd.service -f
```

## Build From Source (xc)

This repository defines `xc` tasks under the `Tasks` heading below.

Examples:

```sh
xc -s -no-tty     # list task names
xc build          # alias for xc build-all
xc build-all      # build both binaries into ./bin/
xc build-server   # build ./bin/webd from ./cmd/webd
xc build-client   # build ./bin/webctl from ./cmd/webctl
xc test           # run all tests
xc check          # validate config.example.yaml
./bin/webd --version
```

## Tasks

### build-client

```sh
mkdir -p ./bin

CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webctl ./cmd/webctl
```

### build-server

```sh
mkdir -p ./bin

CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webd ./cmd/webd
```

### build-all

```sh
mkdir -p ./bin

CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webd ./cmd/webd

CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webctl ./cmd/webctl
```

### build

Alias for `build-all`:

```sh
xc build-all
```

### test

```sh
go test ./...
```

### Quality checks

The [Go quality workflow](.github/workflows/quality.yml) runs tests on Linux
with and without CGO. The CGO job installs libacl headers and runs the race
detector. Neither job changes host accounts or installs systemd services.

Run the same lint gate locally with Go 1.27.4, Git, Bash, and `jq`:

```sh
CGO_ENABLED=0 bash scripts/lint.sh HEAD /tmp/webd-lint
```

Replace `HEAD` with your branch's merge base to include committed changes.
Stage or mark new Go files with `git add -N` so the comparison sees them.
The script builds the pinned NilAway-enabled linter, records all findings in
`full.json` and counts by rule in `summary.txt`, then fails on diagnostics
reported on changed lines. Review the full report for diagnostics outside the
diff. CI publishes both files for Linux and macOS.

### check

```sh
mkdir -p ./bin

CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webd ./cmd/webd
CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webctl ./cmd/webctl
./bin/webctl check --config ./config.example.yaml
```

### run

```sh
mkdir -p ./bin

CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webd ./cmd/webd
./bin/webd
```

### reload

```sh
mkdir -p ./bin

CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webd ./cmd/webd
CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webctl ./cmd/webctl
./bin/webctl reload
```

### setup

```sh
mkdir -p ./bin

CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webd ./cmd/webd
CGO_ENABLED=0 go build \
  -ldflags "-X 'webd/internal/app.BuildTime=$(date -u '+%Y-%m-%dT%H:%M:%SZ')' -X 'webd/internal/app.CommitSHA=$(git rev-parse --short=12 HEAD)'" \
  -o ./bin/webctl ./cmd/webctl
sudo ./bin/webctl setup
```
