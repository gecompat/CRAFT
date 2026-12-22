"""Verify the current launcher process using native operating system credentials."""

import ctypes
import os
from pathlib import Path
import re
import stat
import sys
from uuid import UUID


def _windows_credentials(*, recovery):
    from ctypes import wintypes as win
    import winreg

    pointer = ctypes.c_void_p
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)

    def api(library, name, result, *parameters):
        function = getattr(library, name)
        function.restype = result
        function.argtypes = parameters
        return function

    current_process = api(kernel, "GetCurrentProcess", win.HANDLE)
    current_thread = api(kernel, "GetCurrentThread", win.HANDLE)
    close = api(kernel, "CloseHandle", win.BOOL, win.HANDLE)
    open_process = api(advapi, "OpenProcessToken", win.BOOL,
                       win.HANDLE, win.DWORD, ctypes.POINTER(win.HANDLE))
    open_thread = api(advapi, "OpenThreadToken", win.BOOL,
                      win.HANDLE, win.DWORD, win.BOOL, ctypes.POINTER(win.HANDLE))
    get_info = api(advapi, "GetTokenInformation", win.BOOL,
                   win.HANDLE, ctypes.c_int, pointer, win.DWORD, ctypes.POINTER(win.DWORD))

    query = 0x0008  # TOKEN_QUERY
    thread_token = win.HANDLE()
    if open_thread(current_thread(), query, True, ctypes.byref(thread_token)):
        close(thread_token)
        raise PermissionError("An impersonating launcher is unsupported")
    if ctypes.get_last_error() != 1008:  # ERROR_NO_TOKEN
        raise PermissionError("Could not verify the launcher thread")

    token = win.HANDLE()
    if not open_process(current_process(), query | (0x0002 if recovery else 0),
                        ctypes.byref(token)):
        raise PermissionError("Could not verify the launcher process")

    def information(kind, buffer):
        size = win.DWORD()
        if not get_info(token, kind, ctypes.byref(buffer), ctypes.sizeof(buffer),
                        ctypes.byref(size)):
            raise PermissionError("Could not verify the launcher token")
        return buffer

    try:
        if information(29, win.DWORD()).value:  # TokenIsAppContainer
            raise PermissionError("An app container launcher is unsupported")
        restricted = api(advapi, "IsTokenRestricted", win.BOOL, win.HANDLE)
        if restricted(token):
            raise PermissionError("A restricted launcher is unsupported")
        if recovery:
            if not information(20, win.DWORD()).value:  # TokenElevation
                raise PermissionError("An elevated administrator launcher is required")
            duplicate = api(advapi, "DuplicateToken", win.BOOL, win.HANDLE,
                            ctypes.c_int, ctypes.POINTER(win.HANDLE))
            create_sid = api(advapi, "CreateWellKnownSid", win.BOOL, ctypes.c_int,
                             pointer, pointer, ctypes.POINTER(win.DWORD))
            membership = api(advapi, "CheckTokenMembership", win.BOOL,
                             win.HANDLE, pointer, ctypes.POINTER(win.BOOL))
            administrators = ctypes.create_string_buffer(68)  # SECURITY_MAX_SID_SIZE
            length = win.DWORD(ctypes.sizeof(administrators))
            if not create_sid(26, None, administrators, ctypes.byref(length)):  # WinBuiltinAdministratorsSid
                raise PermissionError("An unrestricted administrator launcher is required")
            duplicate_token = win.HANDLE()
            if not duplicate(token, 2, ctypes.byref(duplicate_token)):  # SecurityImpersonation
                raise PermissionError("Could not verify administrator membership")
            try:
                member = win.BOOL()
                if (not membership(duplicate_token, administrators, ctypes.byref(member))
                        or not member.value):
                    raise PermissionError("An elevated administrator launcher is required")
            finally:
                close(duplicate_token)
            subject = None
        else:
            if not information(12, win.DWORD()).value:  # TokenSessionId
                raise PermissionError("An interactive launcher process is required")
            token_user = information(1, ctypes.create_string_buffer(256))
            sid = ctypes.cast(token_user, ctypes.POINTER(pointer)).contents
            valid_sid = api(advapi, "IsValidSid", win.BOOL, pointer)
            sid_length = api(advapi, "GetLengthSid", win.DWORD, pointer)
            if not valid_sid(sid):
                raise PermissionError("Invalid launcher identity")
            subject = ctypes.string_at(sid, sid_length(sid)).hex()
    finally:
        close(token)

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        machine, kind = winreg.QueryValueEx(key, "MachineGuid")
    if kind != winreg.REG_SZ:
        raise PermissionError("Invalid Windows installation identity")
    return "windows:" + UUID(machine).hex, subject


def _linux_status(proc):
    return dict(line.split(":", 1) for line in (proc / "status").read_text(
        encoding="utf-8").splitlines() if ":" in line)


def _linux_kernel_session(uid):
    # A Unix UID can be reassigned. Bind to the lifetime of the kernel session
    # leader, scoped to this boot, and require the leader's own credentials.
    session = os.getsid(0)
    leader = Path("/proc") / str(session)
    if [int(value) for value in _linux_status(leader)["Uid"].split()] != [uid] * 4:
        raise PermissionError("Launcher and session leader differ")
    fields = (leader / "stat").read_bytes().rsplit(b") ", 1)[1].split()
    if int(fields[3]) != session or os.getsid(0) != session:
        raise PermissionError("Unconfirmed launcher session")
    boot = UUID(Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip())
    return f"{boot.hex}:{session}:{int(fields[19])}:{uid}"


def _linux_credentials(*, recovery):
    proc = Path("/proc/self")
    initial_map = ["0", "0", "4294967295"]
    if (proc / "uid_map").read_text(encoding="ascii").split() != initial_map:
        raise PermissionError("A launcher in a mapped user namespace is unsupported")
    uid, effective, saved = os.getresuid()
    if uid != effective or uid != saved:
        raise PermissionError("A set-user-ID launcher is unsupported")
    if recovery:
        caps = int(_linux_status(proc)["CapEff"], 16)
        required = (1 << 1) | (1 << 7) | (1 << 21)  # DAC_OVERRIDE, SETUID, SYS_ADMIN
        if uid or caps & required != required:
            raise PermissionError("An unrestricted root launcher is required")
        subject = None
    else:
        subject = _linux_kernel_session(uid)

    with Path("/etc/machine-id").open("rb") as stream:
        mode = os.fstat(stream.fileno())
        machine = stream.read(64).strip()
    if (not stat.S_ISREG(mode.st_mode) or mode.st_uid != 0
            or mode.st_mode & 0o022 or not re.fullmatch(rb"[0-9a-f]{32}", machine)):
        raise PermissionError("Invalid Linux installation identity")
    return "linux:" + UUID(machine.decode("ascii")).hex, subject


def _credentials(*, recovery):
    try:
        if sys.platform == "win32":
            return _windows_credentials(recovery=recovery)
        if sys.platform.startswith("linux"):
            return _linux_credentials(recovery=recovery)
    except (OSError, ValueError, KeyError, IndexError):
        raise PermissionError("Native launcher credentials unavailable") from None
    raise PermissionError("Native launcher credentials unavailable")


def native_os_identity():
    """Return issuer and subject for this local launcher process only."""
    return _credentials(recovery=False)


def native_recovery_host():
    """Return the host scope only with native OS administrative authority."""
    return _credentials(recovery=True)[0]
