package app

import (
	"errors"
	"io"
	"log/syslog"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestDialSyslogWriterPreservesSocketFailures(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	first, second := filepath.Join(dir, "first.sock"), filepath.Join(dir, "second.sock")
	_, err := dialSyslogWriter(syslog.LOG_DAEMON|syslog.LOG_INFO, "webd-test", first, second)
	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		t.Fatalf("dial error = %v, want underlying network error", err)
	}

	for _, field := range []string{"webd-test", first, second} {
		if !strings.Contains(err.Error(), field) {
			t.Errorf("dial error = %v, missing %q", err, field)
		}
	}
}

func TestLoggerSetClosePreservesAllFailures(t *testing.T) {
	t.Parallel()

	first, second := errors.New("first close failure"), errors.New("second close failure")
	logs := LoggerSet{closers: []io.Closer{failedCloser{err: first}, failedCloser{err: second}}}
	if err := logs.Close(); !errors.Is(err, first) || !errors.Is(err, second) {
		t.Fatalf("close error = %v, want both failures", err)
	}
}

type failedCloser struct {
	err error
}

func (c failedCloser) Close() error {
	return c.err
}
