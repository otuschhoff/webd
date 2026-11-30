package cli

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestExecuteControlDispatch(t *testing.T) {
	dir := cliTestDir(t)
	cfg := filepath.Join(dir, "source.yaml")
	writeCLITestFile(t, cfg, "routes:\n  - path: /from-flag/\n    handler: http://127.0.0.1:8080\n")
	t.Setenv("NO_COLOR", "1")

	for _, tt := range []struct {
		name       string
		args       []string
		wantStdout string
		wantErr    string
		wantStderr string
	}{
		{name: "root help", wantStdout: "HTTPS proxy control-plane commands"},
		{name: "version alias", args: []string{"v"}, wantStdout: "webctl "},
		{
			name:       "help resolves nested command",
			args:       []string{"help", "letsencrypt-timer", "modify"},
			wantStdout: "--renew-before",
		},
		{
			name:       "group help",
			args:       []string{"config", "route"},
			wantStdout: "webctl config route [command]",
		},
		{
			name:       "config list uses inherited flag",
			args:       []string{"config", "list", "--config", cfg},
			wantStdout: "path: /from-flag/",
		},
		{
			name:       "nested list uses inherited flag before command",
			args:       []string{"--config", cfg, "config", "route", "list"},
			wantStdout: "/from-flag/",
		},
		{
			name:       "second root reads its own config flag",
			args:       []string{"config", "list", "--config", dir},
			wantErr:    "read config",
			wantStderr: "read config",
		},
		{
			name:       "unknown root command returns and prints error",
			args:       []string{"nonexistent-command"},
			wantErr:    `unknown command "nonexistent-command"`,
			wantStderr: "Run 'webctl --help' for usage.",
		},
		{
			name:       "invalid route index flag prints usage to stderr",
			args:       []string{"config", "route", "modify", "--config", cfg, "--index=not-a-number"},
			wantErr:    `invalid argument "not-a-number" for "--index" flag`,
			wantStderr: "Usage:\n  webctl config route modify",
		},
		{
			name:       "completion accepts its shell argument",
			args:       []string{"completion", "tcsh"},
			wantStdout: "# csh/tcsh completion for webctl\n",
		},
		{
			name:       "completion rejects missing shell",
			args:       []string{"completion"},
			wantErr:    "accepts 1 arg(s), received 0",
			wantStderr: "Usage:",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := executeControl(newControlCommand(), tt.args, &stdout, &stderr)
			if tt.wantErr != "" {
				assertCLIError(t, err, tt.wantErr)
			} else if err != nil {
				t.Fatal(err)
			}
			for _, stream := range []struct{ name, got, want string }{
				{name: "stdout", got: stdout.String(), want: tt.wantStdout},
				{name: "stderr", got: stderr.String(), want: tt.wantStderr},
			} {
				if stream.want == "" && stream.got != "" {
					t.Errorf("unexpected %s: %q", stream.name, stream.got)
				}
				if stream.want != "" && !strings.Contains(stream.got, stream.want) {
					t.Errorf("%s = %q, want %q", stream.name, stream.got, stream.want)
				}
			}
		})
	}
}

func TestExecuteControlRejectsStrayArgs(t *testing.T) {
	t.Parallel()

	commands := []string{
		"version", "check", "reload", "setup", "letsencrypt",
		"reload-timer", "reload-timer add", "reload-timer modify", "reload-timer show", "reload-timer delete",
		"letsencrypt-timer", "letsencrypt-timer add", "letsencrypt-timer modify",
		"letsencrypt-timer list", "letsencrypt-timer delete", "letsencrypt-timer run",
		"config", "config list", "config route", "config route list",
		"config route add", "config route modify", "config route delete", "help config route",
	}
	for _, command := range commands {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			root := newControlCommand()
			fields := strings.Fields(command)
			if fields[0] != "help" {
				target, _, err := root.Find(fields)
				if err != nil {
					t.Fatal(err)
				}
				target.RunE = func(*cobra.Command, []string) error {
					t.Fatal("command ran with stray arguments")
					return nil
				}
			}
			fields = append(fields, "stray")
			const want = `unknown command "stray"`
			assertCLIError(t, executeControl(root, fields, &stdout, &stderr), want)
			if stdout.Len() != 0 || !strings.Contains(stderr.String(), want) {
				t.Errorf("stdout = %q, stderr = %q, want no stdout and %q on stderr", &stdout, &stderr, want)
			}
		})
	}
}

func TestExecuteControlWriteErrors(t *testing.T) {
	t.Parallel()

	cfg := filepath.Join(cliTestDir(t), "source.yaml")
	writeCLITestFile(t, cfg, "routes:\n  - path: /\n    handler: http://127.0.0.1:8080\n")
	writeErr := errors.New("writer failed")
	for _, tt := range []struct {
		name   string
		args   []string
		stdout io.Writer
		stderr io.Writer
		want   error
	}{
		{name: "version", args: []string{"version"}, stdout: failingWriter{err: writeErr}, want: writeErr},
		{name: "help", args: []string{"--help"}, stdout: failingWriter{err: writeErr}, want: writeErr},
		{name: "completion", args: []string{"completion", "fish"}, stdout: failingWriter{err: writeErr}, want: writeErr},
		{name: "diagnostics", args: []string{"bad"}, stderr: failingWriter{err: writeErr}, want: writeErr},
		{
			name:   "short write",
			args:   []string{"config", "list", "--config", cfg},
			stdout: failingWriter{},
			want:   io.ErrShortWrite,
		},
		{
			name:   "route table flush",
			args:   []string{"config", "route", "list", "--config", cfg},
			stdout: failingWriter{err: writeErr},
			want:   writeErr,
		},
		{
			name:   "check stops before network probes",
			args:   []string{"check", "--config", cfg},
			stdout: failingWriter{err: writeErr},
			want:   writeErr,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr := tt.stdout, tt.stderr
			if stdout == nil {
				stdout = io.Discard
			}
			if stderr == nil {
				stderr = io.Discard
			}
			if err := executeControl(newControlCommand(), tt.args, stdout, stderr); !errors.Is(err, tt.want) {
				t.Errorf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }
