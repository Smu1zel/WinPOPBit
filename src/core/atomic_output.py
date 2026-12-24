"""Publish a completed sibling file while preserving Windows file metadata."""

import ctypes
import errno
import os
import stat
import tempfile
from ctypes import wintypes


def _security_descriptor(path, information):
    function = ctypes.WinDLL("advapi32", use_last_error=True).GetFileSecurityW
    function.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    function.restype = wintypes.BOOL
    needed = wintypes.DWORD()
    function(path, information, None, 0, ctypes.byref(needed))
    if not needed.value:
        raise ctypes.WinError(ctypes.get_last_error())
    descriptor = ctypes.create_string_buffer(needed.value)
    if not function(path, information, descriptor, needed.value, ctypes.byref(needed)):
        raise ctypes.WinError(ctypes.get_last_error())
    return descriptor


def _owner_group(path):
    library = ctypes.WinDLL("advapi32", use_last_error=True)
    descriptor = _security_descriptor(path, 0x3)  # OWNER | GROUP
    length = library.GetLengthSid
    length.argtypes = [ctypes.c_void_p]
    length.restype = wintypes.DWORD
    result = []
    for name in ("GetSecurityDescriptorOwner", "GetSecurityDescriptorGroup"):
        function = getattr(library, name)
        function.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        function.restype = wintypes.BOOL
        sid, defaulted = ctypes.c_void_p(), wintypes.BOOL()
        if not function(descriptor, ctypes.byref(sid), ctypes.byref(defaulted)):
            raise ctypes.WinError(ctypes.get_last_error())
        result.append(ctypes.string_at(sid, length(sid)) if sid.value else None)
    return tuple(result)


def _replace_existing(destination, staged, backup):
    function = ctypes.WinDLL("kernel32", use_last_error=True).ReplaceFileW
    function.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    function.restype = wintypes.BOOL
    # No IGNORE_ACL_ERRORS / IGNORE_MERGE_ERRORS: metadata failures must fail.
    if not function(destination, staged, backup, 0, None, None):
        raise ctypes.WinError(ctypes.get_last_error())


def validate_destination(destination):
    """Refuse outputs whose link semantics would change on replacement."""
    try:
        metadata = os.lstat(destination)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(metadata.st_mode):
        raise OSError(errno.EINVAL, "Output must be a regular file", destination)
    if metadata.st_nlink != 1 or getattr(metadata, "st_file_attributes", 0) & 0x400:
        raise OSError(
            errno.EINVAL, "Linked or reparse-point output is not supported", destination
        )
    return metadata


def commit_staged_output(staged, destination):
    """Publish on Windows; retain a recoverable original on replacement errors.

    The caller owns staged and removes it on failure. Existing links/reparse
    points are rejected rather than changing their previous write semantics.
    """
    metadata = validate_destination(destination)
    if os.name != "nt":
        if metadata is None:
            # link creates a new name without clobbering a concurrent creator.
            os.link(staged, destination)
            os.unlink(staged)
        else:
            candidate = os.stat(staged)
            if (candidate.st_uid, candidate.st_gid) != (
                metadata.st_uid,
                metadata.st_gid,
            ):
                os.chown(staged, metadata.st_uid, metadata.st_gid)
            os.chmod(staged, stat.S_IMODE(metadata.st_mode))
            if hasattr(os, "listxattr"):
                for name in os.listxattr(destination):
                    os.setxattr(staged, name, os.getxattr(destination, name))
            os.replace(staged, destination)
        return
    if metadata is None:
        # Windows rename refuses to overwrite a concurrently created destination.
        os.rename(staged, destination)
        return
    if _owner_group(staged) != _owner_group(destination):
        raise PermissionError(
            errno.EACCES, "Cannot preserve output owner/group", destination
        )
    backup = staged + ".original"
    if os.path.lexists(backup):
        raise FileExistsError(
            errno.EEXIST, "Original-backup path already exists", backup
        )
    try:
        _replace_existing(destination, staged, backup)
    except BaseException:
        if os.path.lexists(backup):
            if not os.path.lexists(destination):
                try:
                    os.rename(backup, destination)
                except OSError:
                    pass
            if os.path.lexists(backup):
                print(f"[!] Original backup retained at: {backup}")
        raise
    try:
        os.unlink(backup)
    except OSError as error:
        print(f"[!] Output replaced; original backup retained at '{backup}': {error}")


def write_staged_output(data, output_path, checksum):
    """Write/checksum a sibling candidate and publish only after I/O completes."""
    staged = None
    try:
        destination = os.path.abspath(output_path)
        validate_destination(destination)
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=os.path.dirname(destination),
            prefix=".winpopbit-",
            suffix=".tmp",
            delete=False,
        ) as file:
            staged = file.name
            if file.write(data) != len(data):
                raise OSError("Short write while staging output")
            file.flush()
            os.fsync(file.fileno())
        if not checksum(staged):
            print(f"[-] Failed to update PE checksum for output: {output_path}")
            return False
        with open(staged, "r+b") as file:
            os.fsync(file.fileno())
        commit_staged_output(staged, destination)
        staged = None
    except OSError as error:
        print(f"[-] Failed to write output file '{output_path}': {error}")
        return False
    finally:
        if staged is not None:
            try:
                os.unlink(staged)
            except FileNotFoundError:
                pass
            except OSError as error:
                print(f"[!] Could not remove staged output '{staged}': {error}")
    return True
