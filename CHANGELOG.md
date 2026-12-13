# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [v0.1.4] - 2026-12-13

### Changed
- Refactor `internal/cli/args.go` by splitting `newControlCommand` into focused per-command constructors (`newVersionCommand`, `newReloadCommand`, `newReloadTimerCommand`, `newCheckCommand`, `newSetupCommand`, `newLetsEncryptCommand`, `newLetsEncryptTimerCommand`).
- Eliminate shared mutable flag/option state across `reload-timer` and `letsencrypt-timer` subcommands.
- Deduplicate reload option copying (`applyRunOptionsToReload`) and Let's Encrypt flag registration (`bindLetsEncryptFlags`), and extract named command-group/flag/prefix constants shared with `internal/cli/config_cmd.go`.
- Align `webctl reload` error/usage silencing with sibling commands, guard `commandWriter` with a `sync.Mutex` and wrapped write errors, wrap `cmd.Help()` in `setControlArgs`, buffer `version` output via `strings.Builder` + `io.WriteString`, and modernize sorting/cloning with `slices.Clone` and `slices.SortFunc`.

## [v0.1.3] - 2026-12-13

### Security
- Harden `ensureSymlink` with explicit directory modes (`0o700` for private key directories, `0o755` for public certificate directories) and `crypto/rand` temporary symlink suffixes instead of predictable PID-based names.
- Tighten `letsencrypt-timer` configuration parent directory creation to `0o750`.

### Performance
- Replace full-body `spliceHTML` copying in HTML `<base href>` rewriting with zero-copy `planBaseHrefSplice` + `io.MultiReader`, cutting 1 MiB HTML rewrite heap usage in half (`2.20 MB/op` → `1.13 MB/op`).

### Changed
- Replace package-level schema sync globals in `internal/app/schema.go` with `sync.OnceValues`.
- Deduplicate systemd command execution in `internal/cli/setup.go` via `runSystemctl`, share `defaultSystemdUnitDir`, and name syslog socket constants in `internal/app/log.go`.
- Refactor `expandPathToken` into smaller helpers and rename built-in-shadowing `close` variables.
- Eliminate all remaining `wrapcheck`, `govet` shadow, `forcetypeassert`, `nonamedreturns`, and `unparam` diagnostics across the repository, and add missing package/exported doc comments (including `Version` to fix the `v0.1.2` CI lint gate).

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
