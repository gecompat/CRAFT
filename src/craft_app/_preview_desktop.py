"""Desktop dialogs for the local setup preview using existing platform libraries."""

import ctypes
from contextlib import contextmanager
from pathlib import Path
from socket import gethostname
import os
import sys


class DesktopUnavailable(RuntimeError):
    """The existing desktop runtime could not open a dialog."""


def _function(library, name, parameters, result):
    function = getattr(library, name)
    function.argtypes = parameters
    function.restype = result
    return function


def show_preview_error(text):
    """Report a safe error even when the starter cannot import CRAFT."""
    import ctypes as c
    import os
    import sys

    def bind(library, name, parameters, result):
        function = getattr(library, name)
        function.argtypes = parameters
        function.restype = result
        return function

    try:
        if os.name == "nt":
            from ctypes import wintypes as w

            message = bind(c.WinDLL("user32"), "MessageBoxW",
                           [w.HWND, w.LPCWSTR, w.LPCWSTR, w.UINT], c.c_int)
            if message(None, text, "CRAFT preview", 0x10):
                return
        elif sys.platform.startswith("linux"):
            from ctypes.util import find_library

            library = find_library("gtk-3")
            if library:
                gtk = c.CDLL(library)
                pointer, integer, string = c.c_void_p, c.c_int, c.c_char_p
                if bind(gtk, "gtk_init_check", [pointer, pointer], integer)(None, None):
                    message = bind(gtk, "gtk_message_dialog_new",
                                   [pointer, integer, integer, integer, string], pointer)
                    dialog = message(None, 0, 3, 1, b"%s", string(text.encode("utf-8")))
                    if dialog:
                        try:
                            bind(gtk, "gtk_window_set_title", [pointer, string], None)(dialog, b"CRAFT preview")
                            bind(gtk, "gtk_dialog_run", [pointer], integer)(dialog)
                        finally:
                            bind(gtk, "gtk_widget_destroy", [pointer], None)(dialog)
                        return
    except Exception:
        # A missing or inaccessible desktop must not hide the safe stderr message.
        pass
    if sys.stderr is not None:
        print(text, file=sys.stderr)


def windows_local_appdata():
    folder = ctypes.create_unicode_buffer(260)
    # CSIDL_LOCAL_APPDATA, with no request to create the known folder.
    if ctypes.windll.shell32.SHGetFolderPathW(None, 0x001c, None, 0, folder) != 0:
        raise DesktopUnavailable()
    path = Path(folder.value)
    if not path.is_absolute():
        raise DesktopUnavailable()
    return path


def _folder_prompt(parent, *, install):
    purpose = ("Set up CRAFT on this computer." if install else "Check a location for CRAFT on this computer.")
    next_step = ("Setup creates the folder after you confirm the installation." if install
                 else "The preview checks the location without creating the folder.")
    return (f"{purpose}\nComputer running the starter: {gethostname()}\n\nSelected parent folder:\n{parent}\n\n"
            "Enter an unused folder name, for example CRAFT. Enter just the name.\n"
            f"{next_step}")


@contextmanager
def _windows_setup_window():
    import tkinter

    window = tkinter.Tk()
    closed = False

    def close():
        nonlocal closed
        if not closed:
            closed = True
            window.destroy()

    try:
        window.title("CRAFT local setup")
        window.protocol("WM_DELETE_WINDOW", close)
        window.bind("<Escape>", lambda _event: close())
        yield window, close, lambda: closed
    finally:
        close()


class WindowsDialogs:
    error = staticmethod(show_preview_error)

    def __init__(self, *, install=False):
        self._install = install

    def choose_install_parent(self):
        from tkinter import filedialog, ttk

        initial = windows_local_appdata()
        selected = None
        failure = None
        with _windows_setup_window() as (window, close, closed):
            def choose():
                nonlocal selected, failure
                if closed():
                    return
                try:
                    selected = filedialog.askdirectory(title="Choose a private parent folder",
                                                       parent=window, mustexist=True, initialdir=initial)
                except Exception as error:
                    if not closed():
                        failure = error
                finally:
                    if not closed():
                        window.quit()

            frame = ttk.Frame(window, padding=16)
            frame.grid(sticky="nsew")
            ttk.Label(frame, text="Install CRAFT on this computer. First choose an existing private parent folder.",
                      wraplength=420).grid(
                row=0, column=0, columnspan=2, sticky="w", pady=(0, 12))
            ttk.Button(frame, text="Cancel", command=close).grid(row=1, column=0, sticky="e", padx=(0, 8))
            ttk.Button(frame, text="Choose folder...", command=choose).grid(row=1, column=1, sticky="w")
            window.mainloop()
            if failure is not None:
                raise DesktopUnavailable() from failure
            return Path(selected) if selected and not closed() else None

    def confirm_install(self, text):
        from tkinter import messagebox

        return self._ask(messagebox.askokcancel, "CRAFT local setup", message=text, default="cancel")

    def installed(self, text):
        from tkinter import messagebox

        self._ask(messagebox.showinfo, "CRAFT local setup", message=text)

    def choose_port(self, default):
        from tkinter import simpledialog

        return self._ask(simpledialog.askstring, "CRAFT local setup", prompt="Local portal port:",
                         initialvalue=str(default))

    def _ask(self, show, title, **options):
        import tkinter

        if self._install:
            with _windows_setup_window() as (window, _close, closed):
                try:
                    window.wait_visibility()
                    result = show(title=title, parent=window, **options)
                except tkinter.TclError:
                    if not closed():
                        raise
                    return None
                return None if closed() else result

        window = tkinter.Tk()
        window.withdraw()
        try:
            return show(title=title, parent=window, **options)
        finally:
            window.destroy()

    def choose_parent(self):
        from ctypes import wintypes as w

        shell = ctypes.WinDLL("shell32")
        ole = ctypes.WinDLL("ole32")
        pointer = ctypes.c_void_p

        class BrowseInfo(ctypes.Structure):
            _fields_ = [("owner", w.HWND), ("root", pointer), ("display", w.LPWSTR),
                        ("title", w.LPCWSTR), ("flags", w.UINT), ("callback", pointer),
                        ("data", w.LPARAM), ("icon", ctypes.c_int)]

        initialize = _function(ole, "CoInitializeEx", [pointer, w.DWORD], ctypes.c_long)
        uninitialize = _function(ole, "CoUninitialize", [], None)
        free = _function(ole, "CoTaskMemFree", [pointer], None)
        browse = _function(shell, "SHBrowseForFolderW", [ctypes.POINTER(BrowseInfo)], pointer)
        get_path = _function(shell, "SHGetPathFromIDListW", [pointer, w.LPWSTR], w.BOOL)
        if initialize(None, 2) < 0:  # COINIT_APARTMENTTHREADED
            raise DesktopUnavailable()
        try:
            display = ctypes.create_unicode_buffer(260)
            # Filesystem folders, new dialog style, no New Folder button.
            selection = browse(ctypes.byref(BrowseInfo(
                None, None, ctypes.cast(display, w.LPWSTR), "Choose an existing parent folder",
                0x001 | 0x040 | 0x200, None, 0, 0)))
            if not selection:
                return None
            try:
                path = ctypes.create_unicode_buffer(260)
                if not get_path(selection, path):
                    raise DesktopUnavailable()
                return Path(path.value)
            finally:
                free(selection)
        finally:
            uninitialize()

    def choose_name(self, parent, *, install=False):
        from tkinter import simpledialog

        return self._ask(simpledialog.askstring, "CRAFT local setup" if install else "CRAFT preview",
                         prompt=_folder_prompt(parent, install=install), initialvalue="CRAFT")


class LinuxDialogs:
    error = staticmethod(show_preview_error)

    def __init__(self):
        from ctypes.util import find_library

        library = find_library("gtk-3")
        if not library:
            raise DesktopUnavailable()
        self._gtk = ctypes.CDLL(library)
        if not self._call("gtk_init_check", [ctypes.c_void_p, ctypes.c_void_p], ctypes.c_int, None, None):
            raise DesktopUnavailable()

    def _call(self, name, signature, result, *values):
        return _function(self._gtk, name, signature, result)(*values)

    def _run(self, dialog):
        pointer = ctypes.c_void_p
        self._call("gtk_widget_show_all", [pointer], None, dialog)
        return self._call("gtk_dialog_run", [pointer], ctypes.c_int, dialog)

    def _destroy(self, dialog):
        self._call("gtk_widget_destroy", [ctypes.c_void_p], None, dialog)

    def choose_parent(self):
        pointer, integer, string = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
        chooser = _function(self._gtk, "gtk_file_chooser_dialog_new",
                            [string, pointer, integer, string], pointer)
        # GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER. The remaining arguments are
        # variadic button/response pairs terminated by a null pointer.
        dialog = chooser(b"Choose an existing parent folder", None, 2, b"Cancel",
                         integer(-6), string(b"Select"), integer(-3), pointer())
        try:
            self._call("gtk_file_chooser_set_create_folders", [pointer, integer], None, dialog, 0)
            self._call("gtk_file_chooser_set_local_only", [pointer, integer], None, dialog, 1)
            if self._run(dialog) != -3:
                return None
            result = self._call("gtk_file_chooser_get_filename", [pointer], pointer, dialog)
            if not result:
                raise DesktopUnavailable()
            try:
                return Path(os.fsdecode(ctypes.string_at(result)))
            finally:
                self._call("g_free", [pointer], None, result)
        finally:
            self._destroy(dialog)

    def choose_name(self, parent, *, install=False):
        title = b"CRAFT local setup" if install else b"CRAFT preview"
        description = _folder_prompt(parent, install=install).encode("utf-8", errors="replace")
        return self._entry(title, b"New folder name", b"Use name", b"CRAFT", description=description)

    def choose_port(self, default):
        return self._entry(b"CRAFT local setup", b"Local portal port", b"Check port", str(default).encode())

    def _entry(self, title, prompt, accept, initial=None, *, description=None):
        pointer, integer, string = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
        dialog = self._call("gtk_dialog_new", [], pointer)
        try:
            self._call("gtk_window_set_title", [pointer, string], None, dialog, title)
            add_button = _function(self._gtk, "gtk_dialog_add_button", [pointer, string, integer], pointer)
            add_button(dialog, b"Cancel", -6)
            add_button(dialog, accept, -3)
            content = self._call("gtk_dialog_get_content_area", [pointer], pointer, dialog)
            if description is not None:
                label = self._call("gtk_label_new", [string], pointer, description)
                self._call("gtk_label_set_line_wrap", [pointer, integer], None, label, 1)
                self._call("gtk_label_set_max_width_chars", [pointer, integer], None, label, 64)
                self._call("gtk_box_pack_start", [pointer, pointer, integer, integer, ctypes.c_uint],
                           None, content, label, 0, 0, 12)
            entry = self._call("gtk_entry_new", [], pointer)
            self._call("gtk_entry_set_placeholder_text", [pointer, string], None, entry, prompt)
            if initial is not None:
                self._call("gtk_entry_set_text", [pointer, string], None, entry, initial)
            self._call("gtk_box_pack_start", [pointer, pointer, integer, integer, ctypes.c_uint],
                       None, content, entry, 1, 1, 12)
            if self._run(dialog) != -3:
                return None
            return self._call("gtk_entry_get_text", [pointer], string, entry).decode("utf-8")
        finally:
            self._destroy(dialog)

    def confirm_install(self, text):
        return self._install_message(text, confirm=True) == -3

    def installed(self, text):
        self._install_message(text, confirm=False)

    def _install_message(self, text, *, confirm):
        pointer, integer, string = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
        message = _function(self._gtk, "gtk_message_dialog_new",
                            [pointer, integer, integer, integer, string], pointer)
        dialog = message(None, 0, 2 if confirm else 0, 0 if confirm else 1, b"%s", string(text.encode("utf-8")))
        if not dialog:
            raise DesktopUnavailable()
        try:
            self._call("gtk_window_set_title", [pointer, string], None, dialog, b"CRAFT local setup")
            if confirm:
                add_button = _function(self._gtk, "gtk_dialog_add_button", [pointer, string, integer], pointer)
                add_button(dialog, b"Cancel", -6)
                add_button(dialog, b"Install", -3)
                self._call("gtk_dialog_set_default_response", [pointer, integer], None, dialog, -6)
            return self._run(dialog)
        finally:
            self._destroy(dialog)


def desktop_dialogs(*, install=False):
    if os.name == "nt":
        return WindowsDialogs(install=install)
    if sys.platform.startswith("linux"):
        return LinuxDialogs()
    raise DesktopUnavailable()
