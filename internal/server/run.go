package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"webd/internal/app"
)

const (
	inboundHeaderTimeout = 10 * time.Second
	inboundIdleTimeout   = 90 * time.Second
	shutdownTimeout      = 10 * time.Second
)

// Run serves both listeners until cancellation or a listener failure.
// The caller owns logs and must keep them open until Run returns.
func Run(ctx context.Context, opts RunOptions, logs *app.LoggerSet) error {
	reloads := make(chan os.Signal, 1)
	signal.Notify(reloads, syscall.SIGHUP)
	defer signal.Stop(reloads)

	return run(ctx, opts, logs, reloads)
}

func run(ctx context.Context, opts RunOptions, logs *app.LoggerSet, reloads <-chan os.Signal) error {
	logs.Ops.Printf("startup begin pid=%d uid=%d euid=%d", os.Getpid(), os.Getuid(), os.Geteuid())
	logs.Ops.Printf("startup paths config=%q tls_cert=%q tls_key=%q", opts.ConfigPath, opts.TLSCertPath, opts.TLSKeyPath)
	cfg, err := LoadJSON(opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("load startup config: %w", err)
	}
	routes, err := buildRouteProxies(cfg, logs.Error)
	if err != nil {
		return fmt.Errorf("build startup routes: %w", err)
	}
	var active atomic.Pointer[routeSet]
	active.Store(newRouteSet(routes))
	defer func() { closeRouteProxies(active.Load().routes) }()

	certs, err := newCertReloader(opts.TLSCertPath, opts.TLSKeyPath)
	if err != nil {
		return fmt.Errorf("set up tls: %w", err)
	}
	for i, route := range cfg.Routes {
		target := formatRouteTarget(route)
		if route.WebsocketHandler != nil {
			target += " websocket=" + formatHandler(*route.WebsocketHandler)
		}
		logs.Ops.Printf("route configured index=%d path=%q target=%s", i, strings.TrimSpace(route.Path), target)
	}
	logs.Ops.Printf("webd version=%s", app.VersionString())
	logs.Ops.Printf("webd starting http=%s https=%s config=%s routes=%d", opts.HTTPAddr, opts.HTTPSAddr, opts.ConfigPath, len(routes))
	logs.Ops.Print("reload enabled: send SIGHUP to reload TLS cert/key and proxy config")

	tunnels := &tunnelSet{}
	router := newRequestRouter(&active, logs.Error, opts.HTTPSAddr, certs.AllowsHost)
	handler := accessLogMiddleware(router, logs.Access, tunnels)
	httpSrv := newInboundServer(opts.HTTPAddr, handler)
	httpsSrv := newInboundServer(opts.HTTPSAddr, handler)
	httpsSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certs.GetCertificate}

	endpoints := []endpoint{{server: httpSrv, scheme: "http"}, {server: httpsSrv, scheme: "https"}}
	listeners, err := openEndpoints(ctx, endpoints)
	if err != nil {
		return err
	}

	reloadCtx, stopReload := context.WithCancel(ctx)
	reloadDone := make(chan struct{})
	go func() {
		defer close(reloadDone)
		runReloads(reloadCtx, reloads, opts.ConfigPath, &active, certs, logs)
	}()
	defer func() {
		stopReload()
		<-reloadDone
	}()

	return serveEndpoints(ctx, endpoints, listeners, tunnels, stopReload, shutdownTimeout, logs.Ops)
}

func newInboundServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: inboundHeaderTimeout,
		IdleTimeout:       inboundIdleTimeout,
	}
}

type endpoint struct {
	server *http.Server
	scheme string
}

func (e endpoint) serve(ln net.Listener) error {
	var err error
	if e.server.TLSConfig == nil {
		err = e.server.Serve(ln)
	} else {
		err = e.server.Serve(tls.NewListener(ln, e.server.TLSConfig))
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("serve %s on %s: %w", e.scheme, ln.Addr(), err)
}

func serveEndpoints(
	ctx context.Context,
	endpoints []endpoint,
	listeners []net.Listener,
	tunnels *tunnelSet,
	stopReload context.CancelFunc,
	grace time.Duration,
	ops *log.Logger,
) error {
	results := make(chan error, len(endpoints))
	for i, entry := range endpoints {
		ops.Printf("listening %s on %s", entry.scheme, listeners[i].Addr())
		go func() { results <- entry.serve(listeners[i]) }()
	}

	remaining := len(endpoints)
	var err error
	select {
	case <-ctx.Done():
	case err = <-results:
		remaining--
	}

	stopReload()
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
	defer cancel()
	shutdowns := make(chan error, len(endpoints))
	for _, entry := range endpoints {
		go func() { shutdowns <- shutdownEndpoint(shutdownCtx, entry) }()
	}
	err = errors.Join(err, tunnels.shutdown(shutdownCtx))
	for range endpoints {
		err = errors.Join(err, <-shutdowns)
	}
	for range remaining {
		err = errors.Join(err, <-results)
	}
	return err
}

func openEndpoints(ctx context.Context, endpoints []endpoint) ([]net.Listener, error) {
	listeners := make([]net.Listener, 0, len(endpoints))
	var config net.ListenConfig
	for _, entry := range endpoints {
		ln, err := config.Listen(ctx, "tcp", entry.server.Addr)
		if err != nil {
			err = fmt.Errorf("listen %s on %s: %w", entry.scheme, entry.server.Addr, err)
			for _, opened := range listeners {
				err = errors.Join(err, opened.Close())
			}
			return nil, err
		}
		listeners = append(listeners, ln)
	}
	return listeners, nil
}

func shutdownEndpoint(ctx context.Context, entry endpoint) error {
	if err := entry.server.Shutdown(ctx); err != nil {
		return errors.Join(fmt.Errorf("drain %s: %w", entry.scheme, err), entry.server.Close())
	}
	return nil
}

func runReloads(
	ctx context.Context,
	reloads <-chan os.Signal,
	configPath string,
	active *atomic.Pointer[routeSet],
	certs *certReloader,
	logs *app.LoggerSet,
) {
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-reloads:
			if !ok || ctx.Err() != nil {
				return
			}
			if err := reloadRoutes(configPath, active, logs.Error); err != nil {
				logs.Error.Printf("proxy route reload failed: %v", err)
			} else {
				logs.Ops.Printf("proxy routes reloaded successfully: routes=%d", len(active.Load().routes))
			}
			if err := certs.Reload(); err != nil {
				logs.Error.Printf("tls reload failed: %v", err)
			} else {
				logs.Ops.Print("tls cert/key reloaded successfully")
			}
		}
	}
}

func reloadRoutes(configPath string, active *atomic.Pointer[routeSet], errLog *log.Logger) error {
	cfg, err := LoadJSON(configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	routes, err := buildRouteProxies(cfg, errLog)
	if err != nil {
		return fmt.Errorf("build routes: %w", err)
	}
	closeRouteProxies(active.Swap(newRouteSet(routes)).routes)
	return nil
}
