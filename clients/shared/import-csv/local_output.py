"""Publish a fresh Windows file only after a complete write and final authorization."""
import ctypes
from ctypes import wintypes
import os


def write_confirmed(path, data, check_authorization):
    import msvcrt

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    set_info = kernel.SetFileInformationByHandle
    set_info.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    set_info.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]

    # CREATE_NEW, no sharing, FILE_FLAG_DELETE_ON_CLOSE. Even a killed writer loses the file.
    generic_write, delete_access = 0x40000000, 0x10000
    handle = create(str(path), generic_write | delete_access, 0, None, 1, 0x04000000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    except BaseException:
        kernel.CloseHandle(handle)
        raise
    with os.fdopen(fd, "wb") as out:
        view = memoryview(data)
        while view:
            count = out.write(view[:64 * 1024])
            if not count:
                raise OSError("incomplete CSV write")
            view = view[count:]
        out.flush()
        os.fsync(fd)
        check_authorization()
        # FileDispositionInfoEx with ON_CLOSE alone clears delete-on-close on this handle.
        # If the volume does not implement it the close still removes the uncommitted file.
        on_close = wintypes.DWORD(0x08)
        if not set_info(handle, 21, ctypes.byref(on_close), ctypes.sizeof(on_close)):
            raise ctypes.WinError(ctypes.get_last_error())
