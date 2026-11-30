package cli

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

func TestACMEServiceDoesNotStopAfterFailedStart(t *testing.T) {
	t.Parallel()

	startErr := errors.New("failed to start")
	systemctl := func(args ...string) (string, error) {
		switch args[0] {
		case "show":
			return " failed\n", nil
		case "start":
			return "", startErr
		default:
			t.Fatalf("unexpected systemctl call: %v", args)
			return "", nil
		}
	}
	unexpected := func() error {
		t.Fatal("readiness or issuance ran after failed start")
		return nil
	}
	err := withACMEService(systemctl, unexpected, unexpected)
	if !errors.Is(err, startErr) || err.Error() != fmt.Sprintf("start webd for acme: %s", startErr) {
		t.Fatalf("error = %v, want wrapped start error", err)
	}
}

func TestACMEServiceOwnership(t *testing.T) {
	t.Parallel()

	primary := errors.New("acme failed")
	cleanup := errors.New("stop failed")
	for _, tt := range []struct {
		name, state string
		ready       error
		actions     []string
		wantCleanup bool
	}{
		{name: "existing service", state: "active", actions: []string{"show", "issue"}},
		{
			name: "readiness failure", state: "inactive", ready: primary,
			actions: []string{"show", "start", "ready", "stop"}, wantCleanup: true,
		},
		{
			name: "issuance failure", state: "inactive",
			actions: []string{"show", "start", "ready", "issue", "stop"}, wantCleanup: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var actions []string
			systemctl := func(args ...string) (string, error) {
				actions = append(actions, args[0])
				if args[0] == "stop" {
					return "", cleanup
				}
				return tt.state, nil
			}
			err := withACMEService(systemctl, func() error {
				actions = append(actions, "ready")
				return tt.ready
			}, func() error {
				actions = append(actions, "issue")
				return primary
			})
			if !slices.Equal(actions, tt.actions) {
				t.Fatalf("actions = %v, want %v", actions, tt.actions)
			}
			if !errors.Is(err, primary) || errors.Is(err, cleanup) != tt.wantCleanup {
				t.Fatalf("unexpected error chain: %v", err)
			}
		})
	}
}
