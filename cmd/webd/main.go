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
	logs, err := app.New("webd", true)
	if err != nil {
		log.Printf("fatal: open webd loggers: %v", err)
		return 1
	}
	defer func() {
		if err := logs.Close(); err != nil {
			log.Printf("close webd loggers: %v", err)
		}
	}()
	if err := runDaemon(logs); err != nil {
		logs.Error.Printf("fatal: %v", err)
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
