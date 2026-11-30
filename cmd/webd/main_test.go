package main

import (
	"bytes"
	"errors"
	"log"
	"testing"

	"webd/internal/app"
)

func TestRunWithLoggersReportsOpenFailure(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	open := func(string, bool) (*app.LoggerSet, error) {
		return nil, errors.New("logger unavailable")
	}
	serve := func(*app.LoggerSet) error {
		t.Fatal("started daemon without loggers")
		return nil
	}
	got := runWithLoggers(open, serve, log.New(&stderr, "", 0))
	if got != 1 || stderr.String() != "fatal: open webd loggers: logger unavailable\n" {
		t.Fatalf("exit = %d, stderr = %q", got, stderr.String())
	}
}

func TestRunWithLoggersReportsFailureOnce(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, syslog, stderr string
		failWrite            bool
	}{
		{name: "syslog available", syslog: "fatal: daemon failed\n"},
		{name: "syslog unavailable", failWrite: true, stderr: "fatal: daemon failed (write to syslog: write failed)\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr, syslog bytes.Buffer
			logger := log.New(&syslog, "", 0)
			if tt.failWrite {
				logger.SetOutput(failedLogWriter{})
			}
			open := func(string, bool) (*app.LoggerSet, error) {
				return &app.LoggerSet{Error: logger}, nil
			}
			serve := func(*app.LoggerSet) error { return errors.New("daemon failed") }
			got := runWithLoggers(open, serve, log.New(&stderr, "", 0))
			if got != 1 || syslog.String() != tt.syslog || stderr.String() != tt.stderr {
				t.Fatalf("exit = %d, syslog = %q, stderr = %q", got, syslog.String(), stderr.String())
			}
		})
	}
}

type failedLogWriter struct{}

func (failedLogWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}
