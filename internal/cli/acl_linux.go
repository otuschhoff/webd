//go:build linux && cgo

package cli

/*
#cgo LDFLAGS: -lacl
#include <sys/acl.h>
#include <acl/libacl.h>
#include <errno.h>
#include <stdlib.h>

static int widen_mask(acl_t acl, acl_entry_t mask, acl_entry_t target, acl_perm_t perm) {
	acl_permset_t mask_perms;
	if (acl_get_permset(mask, &mask_perms) < 0)
		return -1;
	int allowed = acl_get_perm(mask_perms, perm);
	if (allowed != 0)
		return allowed < 0 ? -1 : 0;

	// Strip only the bit about to become effective from unrelated group-class entries.
	acl_entry_t entry;
	int result = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry);
	for (; result == 1; result = acl_get_entry(acl, ACL_NEXT_ENTRY, &entry)) {
		acl_tag_t tag;
		if (acl_get_tag_type(entry, &tag) < 0)
			return -1;
		if (entry == target || (tag != ACL_USER && tag != ACL_GROUP && tag != ACL_GROUP_OBJ))
			continue;
		acl_permset_t perms;
		if (acl_get_permset(entry, &perms) < 0 || acl_delete_perm(perms, perm) < 0)
			return -1;
	}
	if (result < 0)
		return -1;
	return acl_add_perm(mask_perms, perm);
}

static int update_user_acl(acl_t *acl, uid_t uid, acl_perm_t perm) {
	acl_entry_t target = NULL;
	acl_entry_t mask = NULL;
	acl_entry_t entry;
	int result = acl_get_entry(*acl, ACL_FIRST_ENTRY, &entry);
	for (; result == 1; result = acl_get_entry(*acl, ACL_NEXT_ENTRY, &entry)) {
		acl_tag_t tag;
		if (acl_get_tag_type(entry, &tag) < 0)
			return -1;
		if (tag == ACL_MASK)
			mask = entry;
		if (tag != ACL_USER)
			continue;
		uid_t *qualifier = acl_get_qualifier(entry);
		if (!qualifier)
			return -1;
		if (*qualifier == uid)
			target = entry;
		acl_free(qualifier);
	}
	if (result < 0)
		return -1;

	// Creating an entry can invalidate existing entry handles.
	int has_mask = mask != NULL;
	if (has_mask && widen_mask(*acl, mask, target, perm) < 0)
		return -1;
	if (!target) {
		if (acl_create_entry(acl, &target) < 0 ||
		    acl_set_tag_type(target, ACL_USER) < 0 ||
		    acl_set_qualifier(target, &uid) < 0)
			return -1;
	}
	acl_permset_t perms;
	if (acl_get_permset(target, &perms) < 0 ||
	    acl_clear_perms(perms) < 0 ||
	    acl_add_perm(perms, perm) < 0)
		return -1;
	// A valid maskless ACL has no other named entries. Its owning group's
	// permissions are all already effective, so the union is safe here.
	return has_mask ? 0 : acl_calc_mask(acl);
}

static int set_user_access_acl(const char *path, uid_t uid, acl_perm_t perm) {
	acl_t acl = acl_get_file(path, ACL_TYPE_ACCESS);
	if (!acl)
		return errno;

	int err = 0;
	if (update_user_acl(&acl, uid, perm) < 0 || acl_set_file(path, ACL_TYPE_ACCESS, acl) < 0)
		err = errno;
	acl_free(acl);
	return err;
}
*/
import "C"

import (
	"fmt"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// setPostfixKeyACL sets read permission for the postfix user on the TLS key file.
func setPostfixKeyACL(keyPath string) error {
	return setPostfixACL(keyPath, C.ACL_READ)
}

// setPostfixDirACL sets execute (search) permission for the postfix user on the directory.
func setPostfixDirACL(dirPath string) error {
	return setPostfixACL(dirPath, C.ACL_EXECUTE)
}

func setPostfixACL(path string, perm C.acl_perm_t) error {
	postfixUser, err := user.Lookup("postfix")
	if err != nil {
		return nil // Keep ACL setup optional when Postfix cannot be resolved.
	}

	uid, err := strconv.ParseUint(postfixUser.Uid, 10, 32)
	if err != nil {
		return fmt.Errorf("parse postfix uid: %w", err)
	}
	return setUserAccessACL(path, uint32(uid), perm)
}

func setUserAccessACL(path string, uid uint32, perm C.acl_perm_t) error {
	if strings.IndexByte(path, 0) >= 0 {
		return fmt.Errorf("set access ACL on %q for uid %d: %w", path, uid, syscall.EINVAL)
	}
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	if errno := C.set_user_access_acl(cPath, C.uid_t(uid), perm); errno != 0 {
		return fmt.Errorf("set access ACL on %q for uid %d: %w", path, uid, syscall.Errno(errno))
	}
	return nil
}
