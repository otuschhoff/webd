package app

import (
	"errors"
	"fmt"
	"io"
	"log"
	"log/syslog"
	"os"
)

// LoggerSet groups the operational, error, and optional access syslog loggers.
type LoggerSet struct {
	Ops     *log.Logger
	Error   *log.Logger
	Access  *log.Logger
	closers []io.Closer
}

// New creates syslog-backed loggers for a daemon component.
func New(component string, includeAccess bool) (*LoggerSet, error) {
	return newWithMirror(component, includeAccess, nil)
}

// NewForCommand creates loggers for command-style execution and mirrors log
// messages to stdout when not running under systemd.
func NewForCommand(component string, includeAccess bool) (*LoggerSet, error) {
	return NewForCommandWithOutput(component, includeAccess, os.Stdout)
}

// NewForCommandWithOutput mirrors command logs to output when not under systemd.
func NewForCommandWithOutput(component string, includeAccess bool, output io.Writer) (*LoggerSet, error) {
	if runningUnderSystemd() {
		output = nil
	}
	return newWithMirror(component, includeAccess, output)
}

func newWithMirror(component string, includeAccess bool, mirror io.Writer) (*LoggerSet, error) {
	opsLogger, opsCloser, err := newLogger(component+"-ops", syslog.LOG_INFO, mirror)
	if err != nil {
		return nil, err
	}
	errLogger, errCloser, err := newLogger(component+"-error", syslog.LOG_ERR, mirror)
	if err != nil {
		return nil, errors.Join(err, closeLogWriter(opsCloser))
	}

	ls := &LoggerSet{
		Ops:     opsLogger,
		Error:   errLogger,
		closers: []io.Closer{opsCloser, errCloser},
	}

	if includeAccess {
		accessLogger, accessCloser, accessErr := newLogger(component+"-access", syslog.LOG_INFO, mirror)
		if accessErr != nil {
			return nil, errors.Join(accessErr, ls.Close())
		}
		ls.Access = accessLogger
		ls.closers = append(ls.closers, accessCloser)
	}

	return ls, nil
}

// Close closes all underlying syslog writers.
func (l *LoggerSet) Close() error {
	var result error
	for _, c := range l.closers {
		if err := closeLogWriter(c); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

func closeLogWriter(closer io.Closer) error {
	if err := closer.Close(); err != nil {
		return fmt.Errorf("close syslog writer: %w", err)
	}
	return nil
}

const (
	jailedSyslogSocketPath = "/run/webd/dev/log"
	hostSyslogSocketPath   = "/dev/log"
)

func newLogger(tag string, severity syslog.Priority, mirror io.Writer) (*log.Logger, io.Closer, error) {
	writer, err := dialSyslogWriter(syslog.LOG_DAEMON|severity, tag, jailedSyslogSocketPath, hostSyslogSocketPath)
	if err != nil {
		return nil, nil, err
	}
	loggerWriter := io.Writer(writer)
	if mirror != nil {
		loggerWriter = io.MultiWriter(writer, mirror)
	}
	return log.New(loggerWriter, "", 0), writer, nil
}

func runningUnderSystemd() bool {
	if os.Getenv("INVOCATION_ID") != "" {
		return true
	}
	if os.Getenv("JOURNAL_STREAM") != "" {
		return true
	}
	if os.Getenv("NOTIFY_SOCKET") != "" {
		return true
	}
	if os.Getenv("LISTEN_PID") != "" {
		return true
	}
	return false
}

func dialSyslogWriter(priority syslog.Priority, tag string, addresses ...string) (*syslog.Writer, error) {
	var causes error
	for _, addr := range addresses {
		writer, err := syslog.Dial("unixgram", addr, priority, tag)
		if err == nil {
			return writer, nil
		}
		causes = errors.Join(causes, fmt.Errorf("dial %s: %w", addr, err))
	}
	return nil, fmt.Errorf("connect to syslog socket failed for tag %s: %w", tag, causes)
}
