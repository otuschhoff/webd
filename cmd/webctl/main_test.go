package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestWebctlExitCode(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "success", args: []string{"version"}, wantStdout: "webctl "},
		{name: "invalid args", args: []string{"version", "stray"}, wantCode: 1, wantStderr: "fatal: unknown command"},
		{name: "runtime failure", args: []string{"config", "list", "--config", "."}, wantCode: 1, wantStderr: "Error:"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			args := append([]string{"-test.run=^TestWebctlProcess$", "-test.paniconexit0=false", "--"}, tt.args...)
			cmd := exec.CommandContext(t.Context(), os.Args[0], args...) //nolint:gosec // Re-executes the test binary with fixed table inputs.
			cmd.Env = append(os.Environ(), "WEBD_TEST_WEBCTL_PROCESS=1")
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatal(err)
				}
			}
			if code := cmd.ProcessState.ExitCode(); code != tt.wantCode {
				t.Errorf("exit = %d, want %d (stderr: %q)", code, tt.wantCode, &stderr)
			}
			for _, stream := range []struct{ name, got, want string }{
				{name: "stdout", got: stdout.String(), want: tt.wantStdout},
				{name: "stderr", got: stderr.String(), want: tt.wantStderr},
			} {
				if stream.want == "" && stream.got != "" || !strings.Contains(stream.got, stream.want) {
					t.Errorf("%s = %q, want %q", stream.name, stream.got, stream.want)
				}
			}
		})
	}
}

func TestWebctlProcess(_ *testing.T) {
	if os.Getenv("WEBD_TEST_WEBCTL_PROCESS") != "1" {
		return
	}
	os.Args = append(os.Args[:1], os.Args[4:]...)
	main()
	os.Exit(0)
}
