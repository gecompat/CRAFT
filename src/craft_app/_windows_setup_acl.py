"""Read and validate the owner and DACL for a private Windows setup directory."""

import ctypes
from ctypes import wintypes as win
import re


def _api(library, name, result, *parameters):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = parameters
    return function


def _current_user(advapi, kernel, free):
    pointer = ctypes.c_void_p
    open_token = _api(advapi, "OpenProcessToken", win.BOOL, win.HANDLE, win.DWORD,
                      ctypes.POINTER(win.HANDLE))
    process = _api(kernel, "GetCurrentProcess", win.HANDLE)
    close = _api(kernel, "CloseHandle", win.BOOL, win.HANDLE)
    token = win.HANDLE()
    if not open_token(process(), 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
        return None
    try:
        get_info = _api(advapi, "GetTokenInformation", win.BOOL, win.HANDLE, ctypes.c_int,
                         pointer, win.DWORD, ctypes.POINTER(win.DWORD))
        info = ctypes.create_string_buffer(256)  # TOKEN_USER and a bounded SID
        size = win.DWORD()
        if not get_info(token, 1, info, ctypes.sizeof(info), ctypes.byref(size)):  # TokenUser
            return None
        user = ctypes.cast(info, ctypes.POINTER(pointer)).contents
        to_string = _api(advapi, "ConvertSidToStringSidW", win.BOOL, pointer, ctypes.POINTER(win.LPWSTR))
        sid = win.LPWSTR()
        if not to_string(user, ctypes.byref(sid)):
            return None
        try:
            return sid.value
        finally:
            free(ctypes.cast(sid, pointer))
    finally:
        close(token)


def _private_dacl(sddl, user, *, directory=True):
    acl = re.fullmatch(r"O:" + re.escape(user) + r"D:(?:P|AI|AR)*((?:\([^()]+\))+)", sddl)
    if acl is None:
        return False
    owner_inherits_control = False
    for entry in re.findall(r"\(([^()]+)\)", acl[1]):
        fields = entry.split(";")
        if len(fields) != 6:
            return False
        kind, inheritance, rights, object_type, inherited_type, trustee = fields
        if (kind != "A" or object_type or inherited_type
                or not re.fullmatch(r"(?:OI|CI|NP|IO|ID)*", inheritance)
                or trustee not in {user, "OW", "SY", "BA"}):
            return False
        flags = set(re.findall("..", inheritance))
        # Windows can grant these rights to the object's owner through OW.
        # The owner field above binds that trustee to the current account.
        if (trustee in {user, "OW"} and rights in {"FA", "GA", "0x1f01ff"}
                and (not directory or {"OI", "CI"} <= flags)
                and not {"IO", "NP"} & flags):
            owner_inherits_control = True
    return owner_inherits_control


def private_directories(*paths):
    """Accept only plain, owner-private DACLs with inheritable owner control."""
    return _private_paths(paths, directory=True)


def private_files(*paths):
    """Accept only plain, owner-private DACLs with owner control."""
    return _private_paths(paths, directory=False)


def _private_paths(paths, *, directory):
    pointer = ctypes.c_void_p
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32")
    free = _api(kernel, "LocalFree", pointer, pointer)
    user = _current_user(advapi, kernel, free)
    if not user:
        return False
    read = _api(advapi, "GetFileSecurityW", win.BOOL, win.LPCWSTR, win.DWORD, pointer,
                win.DWORD, ctypes.POINTER(win.DWORD))
    to_string = _api(advapi, "ConvertSecurityDescriptorToStringSecurityDescriptorW", win.BOOL,
                     pointer, win.DWORD, win.DWORD, ctypes.POINTER(win.LPWSTR), pointer)
    fields = 5  # OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
    for path in paths:
        size = win.DWORD()
        if read(str(path), fields, None, 0, ctypes.byref(size)) or ctypes.get_last_error() != 122:
            return False  # ERROR_INSUFFICIENT_BUFFER is required for the sizing call.
        if not 0 < size.value <= 65536:
            return False
        descriptor = ctypes.create_string_buffer(size.value)
        if not read(str(path), fields, descriptor, size.value, ctypes.byref(size)):
            return False
        text = win.LPWSTR()
        if not to_string(descriptor, 1, fields, ctypes.byref(text), None):
            return False
        try:
            if not text.value or not _private_dacl(text.value, user, directory=directory):
                return False
        finally:
            free(ctypes.cast(text, pointer))
    return True
