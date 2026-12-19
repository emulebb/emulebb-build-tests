"""Windows handle boundary for owner-only Harness credential files."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
from pathlib import Path


_GENERIC_WRITE = 0x40000000
_WRITE_DAC = 0x00040000
_WRITE_OWNER = 0x00080000
_FILE_READ_ATTRIBUTES = 0x80
_OPEN_ALWAYS = 4
_OPEN_REPARSE_POINT = 0x00200000
_REPARSE_POINT = 0x400
_FILE_PERSISTENT_ACLS = 0x8
_FILE_ALL_ACCESS = 0x001F01FF
_TOKEN_QUERY = 0x8
_TOKEN_USER = 1
_ERROR_INSUFFICIENT_BUFFER = 122
_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x1
_DACL_SECURITY_INFORMATION = 0x4
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_ACL_REVISION = 2


def _function(library, name, result, *arguments):
    function = getattr(library, name)
    function.argtypes = arguments
    function.restype = result
    return function


def _install_private_dacl(kernel, handle: int) -> None:
    """Set the process user as owner and sole grantee in the protected DACL."""
    security = ctypes.WinDLL("advapi32", use_last_error=True)
    pointer = ctypes.c_void_p
    dword = wintypes.DWORD
    win_handle = wintypes.HANDLE
    get_process = _function(kernel, "GetCurrentProcess", win_handle)
    close = _function(kernel, "CloseHandle", wintypes.BOOL, win_handle)
    open_token = _function(security, "OpenProcessToken", wintypes.BOOL, win_handle, dword, ctypes.POINTER(win_handle))
    get_token = _function(security, "GetTokenInformation", wintypes.BOOL, win_handle, ctypes.c_int, pointer,
                          dword, ctypes.POINTER(dword))
    get_sid_size = _function(security, "GetLengthSid", dword, pointer)
    init_acl = _function(security, "InitializeAcl", wintypes.BOOL, pointer, dword, dword)
    allow_sid = _function(security, "AddAccessAllowedAce", wintypes.BOOL, pointer, dword, dword, pointer)
    set_security = _function(security, "SetSecurityInfo", dword, win_handle, ctypes.c_int, dword,
                             pointer, pointer, pointer, pointer)

    token = win_handle()
    if not open_token(get_process(), _TOKEN_QUERY, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = dword()
        if get_token(token, _TOKEN_USER, None, 0, ctypes.byref(size)) or ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER:
            raise ctypes.WinError(ctypes.get_last_error())
        user = ctypes.create_string_buffer(size.value)
        if not get_token(token, _TOKEN_USER, user, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_USER starts with a SID pointer into the live token buffer.
        sid = ctypes.cast(user, ctypes.POINTER(pointer))[0]
        acl = ctypes.create_string_buffer(16 + get_sid_size(sid))  # ACL header plus one ACE header and SID
        if not init_acl(acl, ctypes.sizeof(acl), _ACL_REVISION) or not allow_sid(acl, _ACL_REVISION, _FILE_ALL_ACCESS, sid):
            raise ctypes.WinError(ctypes.get_last_error())
        # The previous owner can rewrite the DACL even if it has no allow ACE.
        information = _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION
        result = set_security(handle, _SE_FILE_OBJECT, information, sid, None, acl, None)
        if result:
            raise ctypes.WinError(result)
    finally:
        close(token)


def open_private_windows_file(path: Path) -> int:
    """Open a non-inherited file descriptor after ordinary users lose access."""
    import msvcrt

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    pointer = ctypes.c_void_p
    win_handle = wintypes.HANDLE
    dword = wintypes.DWORD
    create = _function(kernel, "CreateFileW", win_handle, wintypes.LPCWSTR, dword, dword, pointer, dword, dword, win_handle)
    close = _function(kernel, "CloseHandle", wintypes.BOOL, win_handle)
    get_attributes = _function(kernel, "GetFileInformationByHandleEx", wintypes.BOOL, win_handle, ctypes.c_int, pointer, dword)
    get_volume = _function(kernel, "GetVolumeInformationByHandleW", wintypes.BOOL, win_handle, wintypes.LPWSTR,
                           dword, ctypes.POINTER(dword), ctypes.POINTER(dword), ctypes.POINTER(dword), wintypes.LPWSTR, dword)

    # WHY: Exclusivity protects the opened file while its ACL is replaced. OPEN_ALWAYS
    # keeps existing bytes intact until the ACL change succeeds on that same handle.
    handle = create(str(path), _GENERIC_WRITE | _WRITE_DAC | _WRITE_OWNER | _FILE_READ_ATTRIBUTES, 0, None,
                    _OPEN_ALWAYS, _OPEN_REPARSE_POINT, None)
    if handle == pointer(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attributes = (dword * 2)()  # FILE_ATTRIBUTE_TAG_INFO
        if not get_attributes(handle, 9, attributes, ctypes.sizeof(attributes)):
            raise ctypes.WinError(ctypes.get_last_error())
        if attributes[0] & _REPARSE_POINT:
            raise OSError(f"Credential file must be a regular path: {path}")
        flags = dword()
        if not get_volume(handle, None, 0, None, None, ctypes.byref(flags), None, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        if not flags.value & _FILE_PERSISTENT_ACLS:
            raise OSError(f"Credential file requires a Windows volume with persistent ACLs: {path}")
        _install_private_dacl(kernel, handle)
        descriptor = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY | os.O_NOINHERIT)
    except BaseException:
        close(handle)
        raise
    return descriptor
