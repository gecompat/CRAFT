"""Desktop dialogs for the local setup preview using existing platform libraries."""

import ctypes
from pathlib import Path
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


class WindowsDialogs:
    error = staticmethod(show_preview_error)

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

    def choose_name(self):
        import tkinter
        from tkinter import simpledialog

        window = tkinter.Tk()
        window.withdraw()
        try:
            return simpledialog.askstring("CRAFT preview", "Name of the new folder:", parent=window)
        finally:
            window.destroy()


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

    def choose_name(self):
        pointer, integer, string = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
        dialog = self._call("gtk_dialog_new", [], pointer)
        try:
            self._call("gtk_window_set_title", [pointer, string], None, dialog, b"CRAFT preview")
            add_button = _function(self._gtk, "gtk_dialog_add_button", [pointer, string, integer], pointer)
            add_button(dialog, b"Cancel", -6)
            add_button(dialog, b"Use name", -3)
            content = self._call("gtk_dialog_get_content_area", [pointer], pointer, dialog)
            entry = self._call("gtk_entry_new", [], pointer)
            self._call("gtk_entry_set_placeholder_text", [pointer, string], None, entry, b"New folder name")
            self._call("gtk_box_pack_start", [pointer, pointer, integer, integer, ctypes.c_uint],
                       None, content, entry, 1, 1, 12)
            if self._run(dialog) != -3:
                return None
            return self._call("gtk_entry_get_text", [pointer], string, entry).decode("utf-8")
        finally:
            self._destroy(dialog)


def desktop_dialogs():
    if os.name == "nt":
        return WindowsDialogs()
    if sys.platform.startswith("linux"):
        return LinuxDialogs()
    raise DesktopUnavailable()
