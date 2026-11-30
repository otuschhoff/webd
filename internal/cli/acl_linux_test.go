//go:build linux && cgo

package cli

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

const (
	// Linux POSIX ACL xattr ABI, independent of the libacl calls under test.
	aclFixtureXattr   = "system.posix_acl_access"
	aclFixtureVersion = 2
	aclFixtureOwner   = 0x01
	aclFixtureUser    = 0x02
	aclFixtureGroup   = 0x04
	aclFixtureNamedG  = 0x08
	aclFixtureMask    = 0x10
	aclFixtureOther   = 0x20
	aclFixtureNoID    = ^uint32(0)
	aclFixtureRead    = 4
	aclFixtureWrite   = 2
	aclFixtureSearch  = 1
)

type aclFixtureEntry struct {
	tag, perms uint16
	id         uint32
}

func TestSetUserAccessACLRestrictiveMask(t *testing.T) {
	t.Parallel()

	const otherUID, targetUID, groupID = 62000, 62001, 62002
	for _, tt := range []struct {
		name        string
		grant       uint16
		isDirectory bool
	}{
		{name: "key_read", grant: aclFixtureRead},
		{name: "directory_search", grant: aclFixtureSearch, isDirectory: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := cliTestDir(t)
			path := filepath.Join(dir, "fixture")
			if tt.isDirectory {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			} else {
				writeCLITestFile(t, path, "fixture")
			}

			// The requested bit is currently masked on all unrelated group-class entries.
			const full = aclFixtureRead | aclFixtureWrite | aclFixtureSearch
			before := []aclFixtureEntry{
				{tag: aclFixtureOwner, perms: full, id: aclFixtureNoID},
				{tag: aclFixtureUser, perms: full, id: otherUID},
				{tag: aclFixtureUser, perms: full, id: targetUID},
				{tag: aclFixtureGroup, perms: full, id: aclFixtureNoID},
				{tag: aclFixtureNamedG, perms: full, id: groupID},
				{tag: aclFixtureMask, perms: aclFixtureWrite, id: aclFixtureNoID},
				{tag: aclFixtureOther, perms: 0, id: aclFixtureNoID},
			}
			writeACLFixture(t, path, before)
			if os.Geteuid() == 0 {
				if err := os.Chmod(dir, 0o711); err != nil {
					t.Fatal(err)
				}
			}
			checkAccess := func(granted bool) {
				t.Helper()
				if os.Geteuid() != 0 {
					return // The xattr assertions also run without permission to switch UIDs.
				}
				flag := "-r"
				if tt.isDirectory {
					flag = "-x"
				}
				assertACLKernelAccess(t, dir, flag, syscall.Credential{Uid: targetUID, Gid: 62003}, granted)
				assertACLKernelAccess(t, dir, flag, syscall.Credential{Uid: otherUID, Gid: 62003}, false)
				assertACLKernelAccess(t, dir, flag, syscall.Credential{Uid: 62004, Gid: groupID}, false)
				ownerGroup := syscall.Credential{Uid: 62004, Gid: uint32(os.Getegid())}
				assertACLKernelAccess(t, dir, flag, ownerGroup, false)
			}
			checkAccess(false)

			// Assert the persisted ACL, including every entry affected by the mask.
			// The unrelated entries remain effectively write-only even though the
			// widened mask allows the target's requested bit.
			after := []aclFixtureEntry{
				{tag: aclFixtureOwner, perms: full, id: aclFixtureNoID},
				{tag: aclFixtureUser, perms: full &^ tt.grant, id: otherUID},
				{tag: aclFixtureUser, perms: tt.grant, id: targetUID},
				{tag: aclFixtureGroup, perms: full &^ tt.grant, id: aclFixtureNoID},
				{tag: aclFixtureNamedG, perms: full &^ tt.grant, id: groupID},
				{tag: aclFixtureMask, perms: aclFixtureWrite | tt.grant, id: aclFixtureNoID},
				{tag: aclFixtureOther, perms: 0, id: aclFixtureNoID},
			}
			for range 2 {
				var err error
				if tt.isDirectory {
					err = setUserAccessACL(path, targetUID, aclFixtureSearch)
				} else {
					err = setUserAccessACL(path, targetUID, aclFixtureRead)
				}
				if err != nil {
					t.Fatal(err)
				}
				assertACLFixture(t, path, after)
				checkAccess(true)
			}
		})
	}
}

func TestSetUserAccessACLMinimal(t *testing.T) {
	t.Parallel()
	const targetUID = 62001
	path := filepath.Join(cliTestDir(t), "key")
	writeCLITestFile(t, path, "fixture")
	if err := os.Chmod(path, 0o620); err != nil {
		t.Fatal(err)
	}
	after := []aclFixtureEntry{
		{tag: aclFixtureOwner, perms: aclFixtureRead | aclFixtureWrite, id: aclFixtureNoID},
		{tag: aclFixtureUser, perms: aclFixtureRead, id: targetUID},
		{tag: aclFixtureGroup, perms: aclFixtureWrite, id: aclFixtureNoID},
		{tag: aclFixtureMask, perms: aclFixtureRead | aclFixtureWrite, id: aclFixtureNoID},
		{tag: aclFixtureOther, perms: 0, id: aclFixtureNoID},
	}
	for range 2 {
		if err := setUserAccessACL(path, targetUID, aclFixtureRead); err != nil {
			t.Fatal(err)
		}
		assertACLFixture(t, path, after)
	}
}

func TestSetUserAccessACLMissingPath(t *testing.T) {
	t.Parallel()
	path := filepath.Join(cliTestDir(t), "missing")
	if err := setUserAccessACL(path, 62001, aclFixtureRead); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("setUserAccessACL(%q) = %v, want not exist", path, err)
	}
}

func assertACLKernelAccess(t *testing.T, dir, flag string, cred syscall.Credential, want bool) {
	t.Helper()
	// Execute only against the fixture, using numeric identities in the child.
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", `test "$1" fixture`, "acl-check", flag)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &cred}

	err := cmd.Run()
	var exitErr *exec.ExitError
	if err != nil && (!errors.As(err, &exitErr) || exitErr.ExitCode() != 1) {
		t.Fatalf("check access as uid %d gid %d: %v", cred.Uid, cred.Gid, err)
	}
	if (err == nil) != want {
		t.Errorf("access %s as uid %d gid %d: got %t, want %t", flag, cred.Uid, cred.Gid, err == nil, want)
	}
}

func writeACLFixture(t *testing.T, path string, entries []aclFixtureEntry) {
	t.Helper()
	err := syscall.Setxattr(path, aclFixtureXattr, aclFixtureBytes(entries), 0)
	if errors.Is(err, syscall.EOPNOTSUPP) {
		t.Skipf("fixture filesystem does not support POSIX ACLs: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func assertACLFixture(t *testing.T, path string, entries []aclFixtureEntry) {
	t.Helper()
	want := aclFixtureBytes(entries)
	got := make([]byte, len(want)+8)
	n, err := syscall.Getxattr(path, aclFixtureXattr, got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:n], want) {
		t.Errorf("access ACL xattr = %x, want %x", got[:n], want)
	}
}

func aclFixtureBytes(entries []aclFixtureEntry) []byte {
	data := binary.LittleEndian.AppendUint32(nil, aclFixtureVersion)
	for _, entry := range entries {
		data = binary.LittleEndian.AppendUint16(data, entry.tag)
		data = binary.LittleEndian.AppendUint16(data, entry.perms)
		data = binary.LittleEndian.AppendUint32(data, entry.id)
	}
	return data
}
