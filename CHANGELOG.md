# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [v0.1.2] - 2026-12-13

### Security
- Reject decoded, percent-encoded, and backslash-delimited `..` path traversal segments with `400 Bad Request` and canonicalize non-canonical paths (`//`, `/./`) prior to route trie matching and forwarding to prevent route prefix and `allowed_ipv4` bypasses.
- Clamp trimmed reverse-proxy route suffixes and clear `RawPath` on traversal/non-canonical input so requests cannot escape configured upstream `target.Path` base paths.
- Eliminate symlink-following `os.Chown`/`os.Chmod` TOCTOU races in `/run/webd` by using `O_DIRECTORY|O_NOFOLLOW` with fd-based `Chown`/`Chmod`, `root:webd` (`0750`/`0640`) ownership, and `writeFileAtomicOwned`/`copyFileAtomicOwned`.
- Validate HTTP-to-HTTPS `301` redirect `Host` headers against the loaded leaf TLS certificate (`400 Bad Request` on malformed/empty hosts, `421 Misdirected Request` on untrusted hosts) and emit `Vary: Host` and `Cache-Control: no-store`.
- Restrict root `SIGHUP` reload targeting to verified `webd` processes matching `/proc/<pid>/comm`, `opts.RunUser` real/effective UID, `/proc/<pid>/exe`, and listening HTTP/HTTPS socket inodes, re-verifying targets immediately before signaling.
- Harden `webctl check` HTTPS/WSS backend probing to verify TLS certificates with `MinVersion: tls.VersionTLS12` by default, skipping verification only when `route.Insecure` is explicitly enabled.
- Guard CIDR bit-shift conversion in `translateAllowedIPv4` against integer overflow.

### Changed
- Require Go `1.27.5` or newer in `go.mod`, CI workflows, and `README.md`.
- Extract shared PEM certificate parsing and trusted CA pool loading helpers into `internal/app/certs.go`.
- Add zero-allocation fast paths for canonical request paths, WebSocket `Connection` header token checks, and pooled `flushStatusRecorder` instances in access-log middleware.
- Resolve all CI lint gate diagnostics, hoist compiled regular expressions to package scope, fix multi-token `int64` overflow checking in `parseHumanInterval`, wrap external errors consistently (`%w`), and modernize sorting with `slices.Sort`/`slices.SortFunc`.

## [v0.1.1] - 2026-12-04

### Changed
- Performance, memory, and reliability improvements for access logging, rejection responses, idle WebSocket tunnels, and daemon reload integration testing.
