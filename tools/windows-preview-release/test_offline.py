"""Run the verifier in a temporary Windows AppContainer with zero network capabilities."""
import argparse
import ctypes as c
from ctypes import wintypes as w
import shutil
import subprocess
import tempfile
from pathlib import Path
from uuid import uuid4

import win32security
from issuer import EXE, ZIP, ROOT, encoded, sha


class Caps(c.Structure):
    _fields_ = [("sid", c.c_void_p), ("capabilities", c.c_void_p), ("count", w.DWORD), ("reserved", w.DWORD)]


class Startup(c.Structure):
    _fields_ = [("cb", w.DWORD), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
                ("x", w.DWORD), ("y", w.DWORD), ("width", w.DWORD), ("height", w.DWORD),
                ("cols", w.DWORD), ("rows", w.DWORD), ("fill", w.DWORD), ("flags", w.DWORD),
                ("show", w.WORD), ("padding", w.WORD), ("reserved2", c.c_void_p),
                ("stdin", w.HANDLE), ("stdout", w.HANDLE), ("stderr", w.HANDLE)]


class StartupEx(c.Structure):
    _fields_ = [("base", Startup), ("attrs", c.c_void_p)]


class ProcessInfo(c.Structure):
    _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("tid", w.DWORD)]


def native(lib, name, types, result=w.BOOL):
    fn = getattr(lib, name)
    fn.argtypes, fn.restype = types, result
    return fn


def require(ok):
    if not ok:
        raise c.WinError(c.get_last_error())


def offline(owner, bundle, output):
    userenv = c.WinDLL("userenv", use_last_error=True)
    kernel = c.WinDLL("kernel32", use_last_error=True)
    pointer = c.c_void_p
    size_ptr = c.POINTER(c.c_size_t)
    profile = "Kagishiro.Test." + uuid4().hex
    sid = pointer()
    create_profile = native(userenv, "CreateAppContainerProfile",
                            [w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, pointer, w.DWORD, c.POINTER(pointer)], c.c_long)
    delete_profile = native(userenv, "DeleteAppContainerProfile", [w.LPCWSTR], c.c_long)
    hr = create_profile(profile, "Kagishiro isolated verifier", "Disposable offline evidence", None, 0, c.byref(sid))
    if hr:
        raise OSError("CreateAppContainerProfile HRESULT " + hex(hr & 0xffffffff))
    try:
        control = Caps(sid, None, 0, 0)
        text_sid = w.LPWSTR()
        convert_sid = native(c.WinDLL("advapi32", use_last_error=True), "ConvertSidToStringSidW",
                             [pointer, c.POINTER(w.LPWSTR)])
        require(convert_sid(sid, c.byref(text_sid)))
        try:
            readable_sid = text_sid.value
        finally:
            native(kernel, "LocalFree", [pointer], pointer)(c.cast(text_sid, pointer))
        init = native(kernel, "InitializeProcThreadAttributeList", [pointer, w.DWORD, w.DWORD, size_ptr])
        update = native(kernel, "UpdateProcThreadAttribute",
                        [pointer, w.DWORD, c.c_size_t, pointer, c.c_size_t, pointer, size_ptr])
        delete_attrs = native(kernel, "DeleteProcThreadAttributeList", [pointer], None)
        needed = c.c_size_t()
        init(None, 1, 0, c.byref(needed))
        storage = c.create_string_buffer(needed.value)
        require(init(storage, 1, 0, c.byref(needed)))
        try:
            require(update(storage, 0, 0x20009, c.byref(control), c.sizeof(control), None, None))
            with tempfile.TemporaryDirectory(prefix="wrel03-offline-", dir=ROOT / ".trial") as name:
                work = Path(name)
                for filename in (EXE, ZIP, "publisher.cer", "release-manifest.json", "release-manifest.sig"):
                    shutil.copyfile(bundle / filename, work / filename)
                for filename in ("Kagishiro-Verify.exe", "Acceptance.exe", "trusted-pin.txt"):
                    shutil.copyfile(owner / filename, work / filename)
                subprocess.run(["icacls", str(work), "/grant", "*" + readable_sid + ":(OI)(CI)(RX)"],
                               check=True, stdout=subprocess.DEVNULL)
                app = work / "Acceptance.exe"
                args = subprocess.list2cmdline([str(app), "verify", str(work), str(work / "trusted-pin.txt")])
                startup = StartupEx()
                startup.base.cb, startup.attrs = c.sizeof(startup), c.addressof(storage)
                info = ProcessInfo()
                create_process = native(kernel, "CreateProcessW", [w.LPCWSTR, w.LPWSTR, pointer, pointer, w.BOOL,
                    w.DWORD, pointer, w.LPCWSTR, c.POINTER(StartupEx), c.POINTER(ProcessInfo)])
                require(create_process(str(app), c.create_unicode_buffer(args), None, None, False,
                    0x80000 | 0x4 | 0x8000000, None, str(work), c.byref(startup), c.byref(info)))
                try:
                    token = win32security.OpenProcessToken(info.process, 8)
                    try:
                        # Query the actual suspended process, rather than reporting requested flags.
                        getinfo = native(c.WinDLL("advapi32", use_last_error=True), "GetTokenInformation",
                                         [w.HANDLE, c.c_int, pointer, w.DWORD, c.POINTER(w.DWORD)])
                        actual = w.DWORD()
                        used = w.DWORD()
                        require(getinfo(int(token), 29, c.byref(actual), c.sizeof(actual), c.byref(used)))
                        length = w.DWORD()
                        getinfo(int(token), 30, None, 0, c.byref(length))
                        groups = c.create_string_buffer(length.value)
                        require(getinfo(int(token), 30, groups, length.value, c.byref(length)))
                        count = w.DWORD.from_buffer(groups).value
                        assert actual.value == 1 and count == 0
                    finally:
                        token.Close()
                    native(kernel, "ResumeThread", [w.HANDLE], w.DWORD)(info.thread)
                    wait = native(kernel, "WaitForSingleObject", [w.HANDLE, w.DWORD], w.DWORD)(info.process, 30000)
                    if wait:
                        raise RuntimeError("AppContainer verifier timed out")
                    code = w.DWORD()
                    require(native(kernel, "GetExitCodeProcess", [w.HANDLE, c.POINTER(w.DWORD)])(info.process, c.byref(code)))
                    if code.value:
                        raise RuntimeError("AppContainer verifier exit " + hex(code.value))
                    receipt = {"appContainer": bool(actual.value), "tokenCapabilities": count, "verifierExit": code.value,
                               "inputSHA256": {n: sha(work / n) for n in (EXE, ZIP, "Kagishiro-Verify.exe", "release-manifest.json")},
                               "networkCapabilities": [], "temporaryProfileRemoved": False}
                finally:
                    native(kernel, "TerminateProcess", [w.HANDLE, w.UINT])(info.process, 1)
                    close = native(kernel, "CloseHandle", [w.HANDLE])
                    close(info.thread)
                    close(info.process)
        finally:
            delete_attrs(storage)
    finally:
        native(c.WinDLL("advapi32"), "FreeSid", [pointer], pointer)(sid)
        if delete_profile(profile):
            raise RuntimeError("Could not remove disposable AppContainer profile")
    receipt["temporaryProfileRemoved"] = True
    output.write_bytes(encoded(receipt))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("owner", "bundle", "output"):
        p.add_argument(name, type=lambda s: Path(s).resolve())
    a = p.parse_args()
    offline(a.owner, a.bundle, a.output)
