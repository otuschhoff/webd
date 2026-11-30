package cli

import (
	"bytes"
	"errors"
	"io"
	"log"
	"strings"
	"syscall"
	"testing"

	"webd/internal/app"
)

func TestSignalReloadTargetsReportsFailureAtOneBoundary(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name        string
		pids        []int
		wantFailure bool
	}{
		{name: "all fail", pids: []int{1, 2}, wantFailure: true},
		{name: "partial success", pids: []int{1, 2, 3}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var diagnostics bytes.Buffer
			logs := &app.LoggerSet{Ops: log.New(io.Discard, "", 0), Error: log.New(&diagnostics, "", 0)}
			err := signalReloadTargets(tt.pids, logs, fakeReloadSignal)
			if tt.wantFailure {
				if !errors.Is(err, syscall.ESRCH) || !errors.Is(err, syscall.EPERM) || diagnostics.Len() != 0 {
					t.Fatalf("error = %v, diagnostics = %q; want both causes returned only", err, diagnostics.String())
				}
				return
			}
			if err != nil || !strings.Contains(diagnostics.String(), "pid=1") || !strings.Contains(diagnostics.String(), "pid=2") {
				t.Fatalf("error = %v, diagnostics = %q; want both failed pids logged only", err, diagnostics.String())
			}
		})
	}
}

func fakeReloadSignal(pid int, signal syscall.Signal) error {
	if signal != syscall.SIGHUP {
		return syscall.EINVAL
	}
	switch pid {
	case 1:
		return syscall.ESRCH
	case 2:
		return syscall.EPERM
	default:
		return nil
	}
}
