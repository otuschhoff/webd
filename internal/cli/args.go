package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"webd/internal/app"
	"webd/internal/server"
)

const (
	cmdGroupInfo     = "info"
	cmdGroupOps      = "ops"
	fatalErrorPrefix = "fatal:"
	flagCertPath     = "cert-path"
	flagKeyPath      = "key-path"
)

// ExecuteControl runs the control-plane CLI (check, reload, setup, letsencrypt).
func ExecuteControl() error {
	return executeControl(newControlCommand(), os.Args[1:], os.Stdout, os.Stderr)
}

func executeControl(root *cobra.Command, args []string, out, errOut io.Writer) error {
	stdout := &commandWriter{Writer: out}
	stderr := &commandWriter{Writer: errOut}
	root.SetArgs(slices.Clone(args))
	root.SetOut(stdout)
	root.SetErr(stderr)

	cmd, err := root.ExecuteC()
	if err != nil {
		if cmd == nil {
			cmd = root
		}
		err = reportCommandError(root, cmd, args, stderr, err)
	}
	// Cobra's help and some completion generators do not propagate write errors.
	if outErr := stdout.firstErr(); outErr != nil && !errors.Is(err, outErr) {
		outputErr := fmt.Errorf("write command output: %w", outErr)
		if err == nil {
			err = printCommandOutput(stderr, "%s %v\n", fatalErrorPrefix, outputErr)
		}
		err = errors.Join(err, outputErr)
	}
	if diagErr := stderr.firstErr(); diagErr != nil && !errors.Is(err, diagErr) {
		err = errors.Join(err, fmt.Errorf("write command diagnostics: %w", diagErr))
	}
	return err
}

func reportCommandError(root, cmd *cobra.Command, args []string, out io.Writer, cause error) error {
	_, _, lookupErr := root.Find(args)
	if lookupErr != nil {
		return errors.Join(cause, printCommandOutput(out,
			"%s %v\nRun '%s --help' for usage.\n", cmd.ErrPrefix(), cause, cmd.CommandPath()))
	}
	prefix := cmd.ErrPrefix()
	if cmd != root && cmd.SilenceErrors {
		prefix = fatalErrorPrefix
	}
	result := errors.Join(cause, printCommandOutput(out, "%s %v\n", prefix, cause))
	if cmd == root || !cmd.SilenceUsage {
		result = errors.Join(result, printCommandOutput(out, "%s\n", cmd.UsageString()))
	}
	return result
}

type commandWriter struct {
	io.Writer
	mu  sync.Mutex
	err error
}

func (w *commandWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.Writer.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		err = fmt.Errorf("write command stream: %w", err)
	}
	if w.err == nil {
		w.err = err
	}
	return n, err
}

func (w *commandWriter) firstErr() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func printCommandOutput(w io.Writer, format string, args ...any) error {
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		return fmt.Errorf("write command output: %w", err)
	}
	return nil
}

func newControlCommand() *cobra.Command {
	runOpts := DefaultRunOptions()
	runUser := DefaultRunUser

	rootCmd := &cobra.Command{
		Use:           "webctl",
		Short:         "HTTPS proxy control-plane commands",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	// Groups are runnable to validate stray args, but still only advertise subcommands.
	rootCmd.SetUsageTemplate(strings.Replace(rootCmd.UsageTemplate(),
		"{{if .Runnable}}", "{{if and .Runnable (not .HasSubCommands)}}", 1))
	rootCmd.AddGroup(
		&cobra.Group{ID: cmdGroupInfo, Title: "Info Commands"},
		&cobra.Group{ID: cmdGroupOps, Title: "Control Commands"},
	)
	addCompletionCommand(rootCmd)
	rootCmd.SetHelpCommand(newHelpCommand(rootCmd))

	rootCmd.PersistentFlags().StringVar(&runOpts.ConfigPath, "config", runOpts.ConfigPath, "Path to YAML reverse-proxy config")
	rootCmd.PersistentFlags().StringVar(&runOpts.HTTPAddr, "http-addr", runOpts.HTTPAddr, "HTTP listen address")
	rootCmd.PersistentFlags().StringVar(&runOpts.HTTPSAddr, "https-addr", runOpts.HTTPSAddr, "HTTPS listen address")
	rootCmd.PersistentFlags().StringVar(&runOpts.TLSCertPath, "tls-cert", runOpts.TLSCertPath, "TLS certificate file")
	rootCmd.PersistentFlags().StringVar(&runOpts.TLSKeyPath, "tls-key", runOpts.TLSKeyPath, "TLS private key file")
	rootCmd.PersistentFlags().StringVar(&runUser, "run-user", runUser, "Expected runtime user for the server process")

	rootCmd.AddCommand(
		newVersionCommand(),
		newReloadCommand(&runOpts, &runUser),
		newReloadTimerCommand(),
		newCheckCommand(&runOpts),
		newConfigCommand(&runOpts),
		newSetupCommand(),
		newLetsEncryptCommand(&runOpts, &runUser),
		newLetsEncryptTimerCommand(&runOpts, &runUser),
	)
	for _, cmd := range rootCmd.Commands() {
		setControlArgs(cmd)
	}
	return rootCmd
}

func applyRunOptionsToReload(dst *Options, run server.RunOptions, runUser string) {
	dst.HTTPAddr = run.HTTPAddr
	dst.HTTPSAddr = run.HTTPSAddr
	dst.RunUser = runUser
	dst.ConfigSource = run.ConfigPath
	dst.TLSCertDest = run.TLSCertPath
	dst.TLSKeyDest = run.TLSKeyPath
}

func bindLetsEncryptFlags(cmd *cobra.Command, opts *LetsEncryptOptions) {
	fs := cmd.Flags()
	fs.StringVar(&opts.Host, "host", opts.Host, "DNS host name to request (defaults to local FQDN)")
	fs.StringVar(&opts.Email, "email", opts.Email, "Contact email for ACME account (defaults to it@<domain-of-host>)")
	fs.StringVar(&opts.DirectoryURL, "directory-url", opts.DirectoryURL, "ACME directory URL")
	fs.StringVar(&opts.ChallengeDir, "challenge-dir", opts.ChallengeDir, "Directory where webd serves ACME HTTP-01 challenge files")
	fs.StringVar(&opts.CertPath, flagCertPath, opts.CertPath, "Path to save certificate chain PEM")
	fs.StringVar(&opts.KeyPath, flagKeyPath, opts.KeyPath, "Path to save private key PEM")
	fs.BoolVar(&opts.Deploy, "deploy", opts.Deploy, "Deploy to running webd after issuance")
	fs.BoolVar(&opts.NoPostfixACL, "no-postfix-acl", opts.NoPostfixACL, "Disable setting postfix user ACL on TLS key")
}

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:           "version",
		Aliases:       []string{"v", "V"},
		Short:         "Show build, Go, and dependency versions",
		SilenceUsage:  true,
		SilenceErrors: true,
		GroupID:       cmdGroupInfo,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return printVersionInfo(cmd.OutOrStdout())
		},
	}
}

func newReloadCommand(runOpts *server.RunOptions, runUser *string) *cobra.Command {
	reloadOpts := DefaultOptions()
	cmd := &cobra.Command{
		Use:           "reload",
		Short:         "Stage TLS artifacts under /run and reload running webd",
		SilenceUsage:  true,
		SilenceErrors: true,
		GroupID:       cmdGroupOps,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts := reloadOpts
			applyRunOptionsToReload(&opts, *runOpts, *runUser)
			return runReload(cmd.ErrOrStderr(), opts)
		},
	}
	cmd.Flags().StringVar(&reloadOpts.TLSCertSource, "tls-cert-source", reloadOpts.TLSCertSource, "Source TLS certificate path copied into runtime TLS path")
	cmd.Flags().StringVar(&reloadOpts.TLSKeySource, "tls-key-source", reloadOpts.TLSKeySource, "Source TLS private key path copied into runtime TLS path")
	cmd.Flags().BoolVarP(&reloadOpts.Force, "force", "f", reloadOpts.Force, "Reload even when staged runtime artifacts are unchanged")
	cmd.Flags().BoolVar(&reloadOpts.OnlyLocalTLS, "only-local-tls", reloadOpts.OnlyLocalTLS, "Only compare and stage local TLS cert/key files; skip runtime config and handler trust material updates")
	cmd.Flags().BoolVar(&reloadOpts.PrepareOnly, "prepare-only", reloadOpts.PrepareOnly, "Only stage runtime TLS files without signaling running process")
	return cmd
}

func newReloadTimerCommand() *cobra.Command {
	groupCmd := &cobra.Command{
		Use:     "reload-timer",
		Short:   "Manage periodic local TLS refresh timer for webd",
		GroupID: cmdGroupOps,
	}

	addInterval := defaultReloadTimerPeriod
	addCmd := &cobra.Command{
		Use:           "add",
		Short:         "Install and enable daily local TLS refresh timer",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runReloadTimerAdd(cmd.OutOrStdout(), cmd.ErrOrStderr(), addInterval)
		},
	}
	addCmd.Flags().StringVarP(&addInterval, "interval", "i", addInterval, "Timer interval (e.g. 10m, 1h, 12h, 1d)")

	showCmd := &cobra.Command{
		Use:           "show",
		Short:         "Show current reload timer setup and runtime state",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runReloadTimerShow(cmd.OutOrStdout())
		},
	}

	modifyInterval := defaultReloadTimerPeriod
	modifyCmd := &cobra.Command{
		Use:           "modify",
		Short:         "Modify reload timer settings",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runReloadTimerModify(cmd.OutOrStdout(), cmd.ErrOrStderr(), modifyInterval)
		},
	}
	modifyCmd.Flags().StringVarP(&modifyInterval, "interval", "i", modifyInterval, "Timer interval (e.g. 10m, 1h, 12h, 1d)")

	deleteCmd := &cobra.Command{
		Use:           "delete",
		Short:         "Disable and remove reload timer",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runReloadTimerDelete(cmd.OutOrStdout())
		},
	}

	groupCmd.AddCommand(addCmd, showCmd, modifyCmd, deleteCmd)
	return groupCmd
}

func newCheckCommand(runOpts *server.RunOptions) *cobra.Command {
	return &cobra.Command{
		Use:           "check",
		Short:         "Validate config and print it in pretty colored YAML",
		SilenceUsage:  true,
		SilenceErrors: true,
		GroupID:       cmdGroupOps,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCheck(*runOpts, cmd.OutOrStdout())
		},
	}
}

func newSetupCommand() *cobra.Command {
	setupOpts := DefaultSetupOptions()
	cmd := &cobra.Command{
		Use:           "setup",
		Short:         "Prepare system user/group, permissions, and service unit",
		SilenceUsage:  true,
		SilenceErrors: true,
		GroupID:       cmdGroupOps,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSetup(cmd.ErrOrStderr(), setupOpts)
		},
	}
	// Intentionally overrides persistent --tls-cert/--tls-key with host source TLS defaults.
	cmd.Flags().StringVar(&setupOpts.TLSKeyPath, "tls-key", setupOpts.TLSKeyPath, "TLS private key path for permission setup")
	cmd.Flags().StringVar(&setupOpts.TLSCertPath, "tls-cert", setupOpts.TLSCertPath, "TLS certificate path for permission setup")
	cmd.Flags().StringVar(&setupOpts.ServicePath, "service-path", setupOpts.ServicePath, "Systemd unit file path")
	cmd.Flags().BoolVar(&setupOpts.Force, "force", setupOpts.Force, "Allow overwriting an existing non-matching systemd unit file")
	return cmd
}

func newLetsEncryptCommand(runOpts *server.RunOptions, runUser *string) *cobra.Command {
	letsEncryptOpts := defaultLetsEncryptOptions()
	cmd := &cobra.Command{
		Use:           "letsencrypt",
		Short:         "Request a Let's Encrypt certificate and deploy it",
		SilenceUsage:  true,
		SilenceErrors: true,
		GroupID:       cmdGroupOps,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts := letsEncryptOpts
			if !cmd.Flags().Changed(flagCertPath) {
				opts.CertPath = ""
			}
			if !cmd.Flags().Changed(flagKeyPath) {
				opts.KeyPath = ""
			}
			applyRunOptionsToReload(&opts.Reload, *runOpts, *runUser)
			return runLetsEncrypt(cmd.ErrOrStderr(), opts)
		},
	}
	bindLetsEncryptFlags(cmd, &letsEncryptOpts)
	return cmd
}

func newLetsEncryptTimerCommand(runOpts *server.RunOptions, runUser *string) *cobra.Command {
	groupCmd := &cobra.Command{
		Use:     "letsencrypt-timer",
		Short:   "Manage periodic Let's Encrypt renewal checks",
		GroupID: cmdGroupOps,
	}

	bindTimerFlags := func(cmd *cobra.Command, opts *LetsEncryptTimerOptions) {
		cmd.Flags().StringVarP(&opts.Interval, "interval", "i", opts.Interval, "Timer interval (e.g. 1d, 1w, 2m)")
		cmd.Flags().StringVar(&opts.RenewBefore, "renew-before", opts.RenewBefore, "Renew certificate when remaining validity is at or below this duration (e.g. 10d)")
		bindLetsEncryptFlags(cmd, &opts.LetsEncrypt)
	}

	addOpts := defaultLetsEncryptTimerOptions()
	addCmd := &cobra.Command{
		Use:           "add",
		Short:         "Install and enable Let's Encrypt renewal timer",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts := addOpts
			applyRunOptionsToReload(&opts.LetsEncrypt.Reload, *runOpts, *runUser)
			return runLetsEncryptTimerAdd(cmd.OutOrStdout(), opts)
		},
	}
	bindTimerFlags(addCmd, &addOpts)

	listCmd := &cobra.Command{
		Use:           "list",
		Short:         "Show Let's Encrypt renewal timer configuration and state",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runLetsEncryptTimerList(cmd.OutOrStdout())
		},
	}

	modifyOpts := defaultLetsEncryptTimerOptions()
	modifyCmd := &cobra.Command{
		Use:           "modify",
		Short:         "Modify Let's Encrypt renewal timer settings",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts := modifyOpts
			applyRunOptionsToReload(&opts.LetsEncrypt.Reload, *runOpts, *runUser)
			return runLetsEncryptTimerModify(cmd.OutOrStdout(), opts)
		},
	}
	bindTimerFlags(modifyCmd, &modifyOpts)

	deleteCmd := &cobra.Command{
		Use:           "delete",
		Short:         "Disable and remove Let's Encrypt renewal timer",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runLetsEncryptTimerDelete(cmd.OutOrStdout())
		},
	}

	runConfigFile := letsEncryptTimerConfigPath
	runCmd := &cobra.Command{
		Use:           "run",
		Short:         "Run one Let's Encrypt renewal check cycle",
		SilenceUsage:  true,
		SilenceErrors: true,
		Hidden:        true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runLetsEncryptTimerRun(cmd.OutOrStdout(), cmd.ErrOrStderr(), runConfigFile)
		},
	}
	runCmd.Flags().StringVar(&runConfigFile, "config-file", runConfigFile, "Path to letsencrypt-timer runtime config file")

	groupCmd.AddCommand(addCmd, listCmd, modifyCmd, deleteCmd, runCmd)
	return groupCmd
}

func setControlArgs(cmd *cobra.Command) {
	if cmd.Args == nil {
		cmd.Args = cobra.NoArgs
	}
	if !cmd.Runnable() && cmd.HasSubCommands() {
		cmd.RunE = func(cmd *cobra.Command, _ []string) error {
			if err := cmd.Help(); err != nil {
				return fmt.Errorf("render help: %w", err)
			}
			return nil
		}
	}
	for _, child := range cmd.Commands() {
		setControlArgs(child)
	}
}

func printVersionInfo(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "webctl %s\n", app.VersionString())
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi == nil {
		b.WriteString("go unknown\ndependencies unknown\n")
	} else {
		fmt.Fprintf(&b, "go %s\ndependencies:\n", strings.TrimSpace(bi.GoVersion))
		writeVersionDependencies(&b, bi.Deps)
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write command output: %w", err)
	}
	return nil
}

func writeVersionDependencies(b *strings.Builder, modules []*debug.Module) {
	deps := make([]*debug.Module, 0, len(modules))
	for _, dep := range modules {
		if dep != nil {
			deps = append(deps, dep)
		}
	}
	slices.SortFunc(deps, func(a, b *debug.Module) int {
		return cmp.Compare(a.Path, b.Path)
	})

	for _, dep := range deps {
		writeVersionDependency(b, dep)
	}
}

func writeVersionDependency(b *strings.Builder, dep *debug.Module) {
	version := dep.Version
	if version == "" {
		version = "unknown"
	}
	if dep.Replace == nil {
		fmt.Fprintf(b, "  %s %s\n", dep.Path, version)
		return
	}
	replVersion := dep.Replace.Version
	if replVersion == "" {
		replVersion = "(local)"
	}
	fmt.Fprintf(b, "  %s %s => %s %s\n", dep.Path, version, dep.Replace.Path, replVersion)
}

func newHelpCommand(rootCmd *cobra.Command) *cobra.Command {
	return &cobra.Command{
		Use:           "help [command]",
		Short:         "Help about any command",
		SilenceUsage:  true,
		SilenceErrors: true,
		GroupID:       cmdGroupInfo,
		Args:          cobra.ArbitraryArgs,
		RunE: func(_ *cobra.Command, args []string) error {
			helpTarget := rootCmd
			if len(args) > 0 {
				found, remaining, err := rootCmd.Find(args)
				if err != nil {
					return fmt.Errorf("find help target: %w", err)
				}
				if err := cobra.NoArgs(found, remaining); err != nil {
					return fmt.Errorf("help: %w", err)
				}
				helpTarget = found
			}
			if err := helpTarget.Help(); err != nil {
				return fmt.Errorf("render help: %w", err)
			}
			return nil
		},
	}
}
