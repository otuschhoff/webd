// Command webd runs the HTTP/HTTPS reverse proxy daemon.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"webd/internal/app"
	"webd/internal/server"
)

const (
	configPath    = "config.json"
	tlsCertPath   = "tls.crt"
	tlsKeyPath    = "tls.key"
	httpAddr      = ":80"
	httpsAddr     = ":443"
	minRuntimeUID = 500
	maxRuntimeUID = 999
)

func main() {
	os.Exit(run())
}

func run() int {
	return runWithLoggers(app.New, runDaemon, log.Default())
}

func runWithLoggers(open func(string, bool) (*app.LoggerSet, error), serve func(*app.LoggerSet) error, fallback *log.Logger) int {
	logs, err := open("webd", true)
	if err != nil {
		fallback.Printf("fatal: open webd loggers: %v", err)
		return 1
	}
	defer func() {
		if err := logs.Close(); err != nil {
			fallback.Printf("close webd loggers: %v", err)
		}
	}()
	if err := serve(logs); err != nil {
		if logErr := logs.Error.Output(1, fmt.Sprintf("fatal: %v", err)); logErr != nil {
			fallback.Printf("fatal: %v (write to syslog: %v)", err, logErr)
		}
		return 1
	}
	return 0
}

func runDaemon(logs *app.LoggerSet) error {
	if len(os.Args) != 1 {
		return errors.New("webd does not accept flags or subcommands; use webctl for control operations")
	}
	euid := os.Geteuid()
	if euid < minRuntimeUID || euid > maxRuntimeUID {
		return fmt.Errorf("euid=%d is outside allowed runtime range %d-%d", euid, minRuntimeUID, maxRuntimeUID)
	}

	opts := server.RunOptions{
		ConfigPath:  configPath,
		HTTPAddr:    httpAddr,
		HTTPSAddr:   httpsAddr,
		TLSCertPath: tlsCertPath,
		TLSKeyPath:  tlsKeyPath,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := server.Run(ctx, opts, logs); err != nil {
		return fmt.Errorf("run webd: %w", err)
	}
	return nil
}
