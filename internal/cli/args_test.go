package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		{name: "version alias", args: []string{"v"}, wantStdout: "webctl "},
		{name: "version rejects stray arg", args: []string{"version", "stray"}, wantErr: `unknown command "stray"`},
		{
			name:       "help resolves nested command",
			args:       []string{"help", "letsencrypt-timer", "modify"},
			wantStdout: "--renew-before",
		},
		{
			name:       "config list uses inherited flag and tolerates stray arg",
			args:       []string{"config", "list", "stray", "--config", cfg},
			wantStdout: "path: /from-flag/",
		},
		{
			name:       "unknown root command returns and prints error",
			args:       []string{"nonexistent-command"},
			wantErr:    `unknown command "nonexistent-command"`,
			wantStderr: `unknown command "nonexistent-command"`,
		},
		{
			name:       "invalid route index flag prints usage to stderr",
			args:       []string{"config", "route", "modify", "--config", cfg, "--index=not-a-number"},
			wantErr:    `invalid argument "not-a-number" for "--index" flag`,
			wantStderr: "Usage:\n  webctl config route modify",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, err := captureControl(t, tt.args)
			if tt.wantErr != "" {
				assertCLIError(t, err, tt.wantErr)
			} else if err != nil {
				t.Fatal(err)
			}
			for _, stream := range []struct{ name, got, want string }{
				{name: "stdout", got: stdout, want: tt.wantStdout},
				{name: "stderr", got: stderr, want: tt.wantStderr},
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

func captureControl(t *testing.T, args []string) (string, string, error) {
	t.Helper()
	dir := cliTestDir(t)
	openCapture := func(name string) *os.File {
		t.Helper()
		file, err := os.CreateTemp(dir, name+"-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := file.Close(); err != nil {
				t.Error(err)
			}
		})
		return file
	}
	out, errOut := openCapture("stdout"), openCapture("stderr")

	// ExecuteControl constructs a fresh root but offers no argument or writer
	// injection. Keep these tests serial and restore the process globals.
	savedArgs, savedOut, savedErr := os.Args, os.Stdout, os.Stderr
	defer func() { os.Args, os.Stdout, os.Stderr = savedArgs, savedOut, savedErr }()
	os.Args, os.Stdout, os.Stderr = append([]string{"webctl"}, args...), out, errOut
	execErr := ExecuteControl()

	readCapture := func(f *os.File) string {
		t.Helper()
		body, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	return readCapture(out), readCapture(errOut), execErr
}
