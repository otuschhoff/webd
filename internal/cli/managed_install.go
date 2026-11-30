package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

type managedFile struct {
	path       string
	data       []byte
	mode       os.FileMode
	uid, gid   int // -1 leaves that ownership field unchanged on the new inode
	linkTarget string
	createOnly bool
	remove     bool
	keepLabel  bool
	expected   os.FileInfo
}

func hasManagedOwner(info os.FileInfo, uid, gid int) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == uid && int(stat.Gid) == gid
}

type stagedManagedFile struct {
	path, dir, backup, next string
	before, after           os.FileInfo
	linkTarget              string
	remove                  bool
	keepBackup              bool
}

// installManagedFiles stages and closes every replacement before publishing any.
// Destinations must be in trusted directories. Renames are atomic per file, not
// across the set; rollback is for reported errors, not process or power loss.
func installManagedFiles(files []managedFile, activate, recoverActivation func() error) error {
	return changeManagedFiles(files, nil, activate, recoverActivation)
}

func changeManagedFiles(files []managedFile, beforePublish, activate, recoverActivation func() error) (result error) {
	staged := make([]*stagedManagedFile, 0, len(files))
	defer func() {
		for _, file := range staged {
			if file.keepBackup {
				continue
			}
			if cleanupErr := os.RemoveAll(file.dir); cleanupErr != nil {
				result = errors.Join(result, fmt.Errorf("clean staging directory %s: %w", file.dir, cleanupErr))
			}
		}
	}()
	if err := stageManagedFiles(files, &staged); err != nil {
		return err
	}
	return publishManagedFiles(staged, beforePublish, activate, recoverActivation)
}

func stageManagedFiles(files []managedFile, staged *[]*stagedManagedFile) error {
	seen := make(map[string]bool, len(files))
	for _, file := range files {
		path, err := managedDestination(file.path)
		if err != nil {
			return err
		}
		file.path = path
		if seen[file.path] {
			return fmt.Errorf("duplicate managed path %s", file.path)
		}
		seen[file.path] = true
		s := &stagedManagedFile{path: file.path}
		stageErr := s.stage(file)
		if s.dir != "" {
			*staged = append(*staged, s)
		}
		if stageErr != nil {
			return fmt.Errorf("stage %s: %w", file.path, stageErr)
		}
	}
	return nil
}

func publishManagedFiles(staged []*stagedManagedFile, beforePublish, activate, recoverActivation func() error) error {
	if beforePublish != nil {
		if err := beforePublish(); err != nil {
			return recoverManagedInstall(fmt.Errorf("prepare managed install activation: %w", err), nil, recoverActivation)
		}
	}
	for i, file := range staged {
		if publishErr := file.publish(); publishErr != nil {
			err := fmt.Errorf("publish %s: %w", file.path, publishErr)
			if beforePublish != nil {
				return recoverManagedInstall(err, staged[:i], recoverActivation)
			}
			return errors.Join(err, restoreManagedFiles(staged[:i]))
		}
	}
	if activate != nil {
		if err := activate(); err != nil {
			return recoverManagedInstall(fmt.Errorf("activate managed install: %w", err), staged, recoverActivation)
		}
	}
	return nil
}

func recoverManagedInstall(cause error, files []*stagedManagedFile, recoverActivation func() error) error {
	result := errors.Join(cause, restoreManagedFiles(files))
	if recoverActivation != nil {
		if err := recoverActivation(); err != nil {
			result = errors.Join(result, fmt.Errorf("recover managed install activation: %w", err))
		}
	}
	return result
}

// Resolve existing parent symlinks, never the final filename. Two spelling
// variants must not refer to a single destination in the same transaction.
func managedDestination(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("empty managed file path")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("make managed path absolute: %w", err)
	}
	parent, err := resolveManagedParent(filepath.Dir(absolute))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(absolute)), nil
}

func resolveManagedParent(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		return resolved, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("resolve managed parent %s: %w", path, err)
	}
	parent := filepath.Dir(path)
	if parent == path {
		return "", fmt.Errorf("resolve managed parent %s: %w", path, err)
	}
	if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
		return "", fmt.Errorf("resolve managed parent %s: %w", path, err)
	}
	resolved, err = resolveManagedParent(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolved, filepath.Base(path)), nil
}

func (s *stagedManagedFile) stage(file managedFile) error {
	before, err := os.Lstat(s.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect destination: %w", err)
	}
	s.before = before
	s.remove = file.remove
	if validateErr := s.validateDestination(file); validateErr != nil {
		return validateErr
	}

	parent := filepath.Dir(s.path)
	if mkdirErr := os.MkdirAll(parent, 0o755); mkdirErr != nil { //nolint:gosec // Installed binaries and public unit/cert files must remain traversable.
		return fmt.Errorf("create destination directory: %w", mkdirErr)
	}
	s.dir, err = os.MkdirTemp(parent, ".webd-install-*")
	if err != nil {
		return fmt.Errorf("create private staging directory: %w", err)
	}
	s.next, s.backup = filepath.Join(s.dir, "new"), filepath.Join(s.dir, "previous")
	if s.before != nil {
		if err := s.backUp(); err != nil {
			return fmt.Errorf("back up destination: %w", err)
		}
	}
	if s.remove {
		return nil
	}
	return s.stageReplacement(file)
}

func (s *stagedManagedFile) validateDestination(file managedFile) error {
	if file.expected != nil && !sameManagedFile(s.before, file.expected) {
		return errors.New("destination changed since preparation")
	}
	if s.remove && s.before == nil {
		return os.ErrNotExist
	}
	if s.before != nil {
		switch {
		case file.createOnly:
			return os.ErrExist
		case file.linkTarget != "" && s.before.Mode()&os.ModeSymlink == 0:
			return errors.New("destination is not a symlink")
		case file.linkTarget == "" && !s.before.Mode().IsRegular():
			return errors.New("destination is not a regular file")
		}
	}
	return nil
}

func (s *stagedManagedFile) stageReplacement(file managedFile) error {
	if file.linkTarget != "" {
		s.linkTarget = file.linkTarget
		if err := os.Symlink(file.linkTarget, s.next); err != nil {
			return fmt.Errorf("stage symlink: %w", err)
		}
	} else if err := writeManagedStage(s.next, file); err != nil {
		return err
	}
	if file.keepLabel && s.before != nil {
		if err := copyManagedSELinuxLabel(s.backup, s.next); err != nil {
			return err
		}
	}
	after, err := os.Lstat(s.next)
	if err != nil {
		return fmt.Errorf("inspect staged replacement: %w", err)
	}
	s.after = after
	return nil
}

func copyManagedSELinuxLabel(src, dst string) error {
	if _, err := os.Stat("/sys/fs/selinux/enforce"); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("check selinux status: %w", err)
	}
	out, err := exec.Command("/usr/bin/chcon", "--reference="+src, "--", dst).CombinedOutput() //nolint:gosec // Fixed executable, no shell, and only private staging paths as operands.
	if err != nil {
		return fmt.Errorf("preserve selinux label: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *stagedManagedFile) backUp() error {
	if s.before.Mode()&os.ModeSymlink == 0 {
		// Keep the original inode, including ownership and extended metadata.
		if err := os.Link(s.path, s.backup); err != nil {
			return fmt.Errorf("link original inode: %w", err)
		}
		return nil
	}
	target, err := os.Readlink(s.path)
	if err != nil {
		return fmt.Errorf("read original link target: %w", err)
	}
	if err := os.Symlink(target, s.backup); err != nil {
		return fmt.Errorf("stage backup symlink: %w", err)
	}
	stat, ok := s.before.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot determine previous link ownership")
	}
	if err := os.Lchown(s.backup, int(stat.Uid), int(stat.Gid)); err != nil {
		return fmt.Errorf("preserve backup link ownership: %w", err)
	}
	return nil
}

func writeManagedStage(path string, file managedFile) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // Exclusively creates a file in the private staging directory.
	if err != nil {
		return fmt.Errorf("create staged file: %w", err)
	}
	_, err = f.Write(file.data)
	if err == nil && (file.uid != -1 || file.gid != -1) {
		err = f.Chown(file.uid, file.gid)
	}
	if err == nil {
		err = f.Chmod(file.mode)
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func (s *stagedManagedFile) publish() error {
	if s.before == nil {
		return s.publishNew()
	}
	current, err := os.Lstat(s.path)
	if err != nil {
		return fmt.Errorf("inspect destination before publication: %w", err)
	}
	if !sameManagedFile(current, s.before) {
		return errors.New("destination changed during staging")
	}
	if s.remove {
		if err := os.Remove(s.path); err != nil {
			return fmt.Errorf("remove managed destination: %w", err)
		}
		return nil
	}

	if err := os.Rename(s.next, s.path); err != nil {
		return fmt.Errorf("replace managed destination: %w", err)
	}
	return nil
}

func (s *stagedManagedFile) publishNew() error {
	if s.linkTarget != "" {
		if err := os.Symlink(s.linkTarget, s.path); err != nil {
			return fmt.Errorf("publish new symlink: %w", err)
		}
		return nil
	}
	// Link with no replacement so a concurrent creation is not lost.
	if err := os.Link(s.next, s.path); err != nil {
		return fmt.Errorf("link staged file into place: %w", err)
	}
	return nil
}

func sameManagedFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

func restoreManagedFiles(files []*stagedManagedFile) error {
	var result error
	for _, s := range slices.Backward(files) {
		if err := s.restore(); err != nil {
			if s.before != nil {
				s.keepBackup = true
				err = fmt.Errorf("%w (original retained at %s)", err, s.backup)
			}
			result = errors.Join(result, fmt.Errorf("restore %s: %w", s.path, err))
		}
	}
	return result
}

func (s *stagedManagedFile) restore() error {
	current, err := os.Lstat(s.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect destination before rollback: %w", err)
	}
	if err := s.validateRollbackDestination(current); err != nil {
		return err
	}
	if s.before != nil {
		if err := os.Rename(s.backup, s.path); err != nil {
			return fmt.Errorf("restore original destination: %w", err)
		}
		return nil
	}
	if current == nil {
		return nil
	}
	if err := os.Remove(s.path); err != nil {
		return fmt.Errorf("remove newly published destination: %w", err)
	}
	return nil
}

func (s *stagedManagedFile) validateRollbackDestination(current os.FileInfo) error {
	switch {
	case current == nil:
		return nil
	case s.remove:
		return errors.New("destination recreated after removal")
	case s.before == nil && s.linkTarget != "":
		target, err := os.Readlink(s.path)
		if err == nil && target == s.linkTarget {
			return nil
		}
	case sameManagedFile(current, s.after):
		return nil
	}
	return errors.New("destination changed after publication")
}

type managedTimerState struct {
	isActive, isEnabled, isRuntimeEnabled bool
}

func readManagedTimerState(unit string, systemctl func(...string) (string, error)) (managedTimerState, error) {
	out, err := systemctl("show", unit, "--property=LoadState,UnitFileState,ActiveState")
	if err != nil && !isUnitNotFoundError(err) {
		return managedTimerState{}, fmt.Errorf("read prior timer state: %w", err)
	}
	state := make(map[string]string)
	for line := range strings.SplitSeq(out, "\n") {
		if key, value, ok := strings.Cut(line, "="); ok {
			state[key] = value
		}
	}
	if err == nil && (state["LoadState"] == "" || state["ActiveState"] == "") {
		return managedTimerState{}, fmt.Errorf("incomplete prior systemd state for %s", unit)
	}
	switch state["UnitFileState"] {
	case "", "enabled", "enabled-runtime", "disabled", "static", "indirect":
	default:
		return managedTimerState{}, fmt.Errorf("cannot safely restore %s from unit file state %q", unit, state["UnitFileState"])
	}
	switch state["ActiveState"] {
	case "", "active", "inactive", "failed":
	default:
		return managedTimerState{}, fmt.Errorf("cannot safely restore %s from active state %q", unit, state["ActiveState"])
	}
	return managedTimerState{
		isActive:         state["ActiveState"] == "active",
		isEnabled:        state["UnitFileState"] == "enabled",
		isRuntimeEnabled: state["UnitFileState"] == "enabled-runtime",
	}, nil
}

// installManagedTimer cleans up side effects from failed activation, restores
// the files, then reloads the old definitions and timer state.
func installManagedTimer(files []managedFile, unit string, restart bool, systemctl func(...string) (string, error)) error {
	state, err := readManagedTimerState(unit, systemctl)
	if err != nil {
		return err
	}
	run := func(args ...string) error {
		_, err := systemctl(args...)
		return err
	}
	var attemptedEnable bool
	reloadNeeded := len(files) > 0
	activate := func() error {
		if reloadNeeded {
			if err := run("daemon-reload"); err != nil {
				return err
			}
		}
		attemptedEnable = true
		return state.activate(unit, restart, run)
	}
	recoverActivation := func() error {
		return state.recoverInstall(unit, reloadNeeded, attemptedEnable, run)
	}
	return installManagedFiles(files, activate, recoverActivation)
}

func (s managedTimerState) activate(unit string, restart bool, run func(...string) error) error {
	err := run("enable", "--now", unit)
	if err == nil && restart {
		err = run("restart", unit)
	}
	if err == nil {
		return nil
	}
	if !s.isEnabled {
		// Remove new enable links while the new unit still exists.
		err = errors.Join(err, run("disable", unit))
	}
	if !s.isActive {
		err = errors.Join(err, run("stop", unit))
	}
	return err
}

func (s managedTimerState) recoverInstall(unit string, reload, attemptedEnable bool, run func(...string) error) error {
	if reload {
		if err := run("daemon-reload"); err != nil {
			return err
		}
	}
	if !attemptedEnable {
		return nil
	}
	var result error
	if s.isRuntimeEnabled {
		result = run("enable", "--runtime", unit)
	}
	if s.isActive {
		result = errors.Join(result, run("restart", unit))
	}
	return result
}

func deleteManagedTimer(paths []string, unit string, systemctl func(...string) (string, error)) (bool, error) {
	files := make([]managedFile, 0, len(paths))
	for _, path := range paths {
		info, err := statSetupRegularFile(path)
		if err != nil {
			return false, err
		}
		if info != nil {
			files = append(files, managedFile{path: path, expected: info, remove: true})
		}
	}
	state, stateErr := readManagedTimerState(unit, systemctl)
	if stateErr != nil {
		return false, stateErr
	}
	disable := func() error {
		_, err := systemctl("disable", "--now", unit)
		if isUnitNotFoundError(err) {
			return nil
		}
		return err
	}
	reload := func() error {
		if len(files) == 0 {
			return nil
		}
		_, err := systemctl("daemon-reload")
		return err
	}
	err := changeManagedFiles(files, disable, reload, func() error {
		if err := reload(); err != nil {
			return err
		}
		return state.recoverDeletion(unit, systemctl)
	})
	return len(files) > 0 && err == nil, err
}

func (s managedTimerState) recoverDeletion(unit string, systemctl func(...string) (string, error)) error {
	var result error
	switch {
	case s.isEnabled:
		_, result = systemctl("enable", unit)
	case s.isRuntimeEnabled:
		_, result = systemctl("enable", "--runtime", unit)
	}
	if s.isActive {
		_, err := systemctl("start", unit)
		result = errors.Join(result, err)
	}
	return result
}
