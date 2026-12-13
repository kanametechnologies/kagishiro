"""Exercise the actual Chrome Load unpacked folder dialog in a dedicated Windows test profile."""
import argparse
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import time

from test_windows import Window, until


def pick_folder(pid, directory):
    """Only send the directory and OK to a dialog owned by this test Chrome PID."""
    user = ctypes.windll.user32
    callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user.SendMessageTimeoutW.argtypes = [wintypes.HWND,wintypes.UINT,wintypes.WPARAM,wintypes.LPARAM,
                                         wintypes.UINT,wintypes.UINT,ctypes.POINTER(ctypes.c_size_t)]
    def list_windows(parent=None):
        windows = []
        @callback
        def each(hwnd, _):
            own = wintypes.DWORD()
            user.GetWindowThreadProcessId(hwnd,ctypes.byref(own))
            ancestor = hwnd
            belongs = own.value==pid
            while ancestor and not belongs:
                ancestor = user.GetWindow(ancestor,4)  # GW_OWNER, potentially the shell's picker process
                if ancestor:
                    user.GetWindowThreadProcessId(ancestor,ctypes.byref(own))
                    belongs = own.value==pid
            if belongs or parent is not None:
                name=ctypes.create_unicode_buffer(128)
                user.GetClassNameW(hwnd,name,128)
                windows.append((hwnd,name.value,user.GetDlgCtrlID(hwnd)))
            return True
        if parent is None:
            user.EnumWindows(each,0)
        else:
            user.EnumChildWindows(parent,each,0)
        return windows
    def dialog():
        return next((h for h,n,_ in list_windows() if n=="#32770" and user.IsWindowVisible(h)),None)
    try:
        hwnd=until(dialog,"test Chrome folder dialog",12)
    except RuntimeError:
        raise RuntimeError("no native picker on the test Chrome desktop: "+str([n for _,n,_ in list_windows()]))
    def find_edit():
        edits=[(h,c) for h,n,c in list_windows(hwnd) if n=="Edit" and user.IsWindowVisible(h)]
        return next((h for h,c in edits if c in (1152,1001)),None)
    try:
        edit=until(find_edit,"folder name control",4)
    except RuntimeError:
        raise RuntimeError("picker controls: "+str([(n,c) for _,n,c in list_windows(hwnd)]))
    buf=ctypes.create_unicode_buffer(str(directory))
    result=ctypes.c_size_t()
    if not user.SendMessageTimeoutW(edit,0x000C,0,ctypes.addressof(buf),2,3000,ctypes.byref(result)):
        raise RuntimeError("dedicated file picker did not accept a folder")
    ok = next(h for h,n,c in list_windows(hwnd) if n=="Button" and c==1)
    user.PostMessageW(ok,0x00f5,0,0)
    time.sleep(1.2)
    if dialog()==hwnd:
        # The shell may first navigate into the supplied folder, then confirm it.
        user.PostMessageW(ok,0x00f5,0,0)
    until(lambda:not dialog(),"test folder picker closed",10)


def personal_installation_count(directory,extension_id=None):
    root=Path(os.environ["LOCALAPPDATA"])/"Google/Chrome/User Data"
    profiles=[p for p in root.glob("*") if p.name=="Default" or p.name.startswith("Profile ")]
    count=0
    for profile in profiles:
        for name in ("Secure Preferences","Preferences"):
            path=profile/name
            if not path.is_file():
                continue
            prefs=json.loads(path.read_bytes().decode("utf-8"))
            for identifier, entry in prefs.get("extensions",{}).get("settings",{}).items():
                if identifier==extension_id or (entry.get("path") and Path(entry["path"])==directory):
                    count+=1
    return {"checkedProfiles":len(profiles),"matchingInstallEntries":count}


def run(args):
    target=args.directory.resolve(strict=True)
    profile=args.profile.resolve()
    if profile.exists() or not (target/"manifest.json").is_file():
        raise ValueError("choose a new dedicated profile and an existing unpacked candidate")
    before=personal_installation_count(target)
    def new_window():
        window=Window(args.chrome,profile,target)
        window.native=True
        return window
    with new_window() as w:
        assert w.installed()==[]
        toolbar="document.querySelector('extensions-manager').shadowRoot.querySelector('extensions-toolbar').shadowRoot"
        dev=toolbar+".querySelector('#devMode')"
        until(lambda:w.js(dev+"!==null"),"extensions toolbar")
        w.js("if(!"+dev+".checked)"+dev+".click(); true")
        load=toolbar+".querySelector('#loadUnpacked')"
        until(lambda:w.js(load+".getBoundingClientRect().width>0"),"visible Load unpacked")
        browser_pid=next(x["id"] for x in w.browser.call("SystemInfo.getProcessInfo")["processInfo"] if x["type"]=="browser")
        w.tab.call("Runtime.evaluate",{"expression":"window.pickerResult='pending';"
                   "chrome.developerPrivate.loadUnpacked({failQuietly:false}).then("
                   "()=>pickerResult='accepted',e=>pickerResult=e.message);true","userGesture":True})
        try:
            pick_folder(browser_pid,target)
        except RuntimeError as exc:
            raise RuntimeError(str(exc)+"; Chrome status "+str(w.js("window.pickerResult"))) from exc
        first=until(w.installed,"registered through system picker",15)
        browser=w.version
    # A fresh process on the same profile: no CDP extension load, no re-selection, no source ZIP.
    with new_window() as w:
        again=until(w.installed,"still installed after native restart",15)
        assert len(first)==len(again)==1 and first[0]["id"]==again[0]["id"]
        w.visit("chrome-extension://"+first[0]["id"]+"/index.html")
        assert w.js("chrome.runtime.id")==first[0]["id"]
    after=personal_installation_count(target,first[0]["id"])
    assert before["matchingInstallEntries"]==after["matchingInstallEntries"]==0
    result=dict(method="chrome://extensions UI + PID-scoped native folder chooser; automated",browser=browser,
                profile=profile.name,first=first,afterRestart=again,dailyBefore=before,dailyAfter=after,
                autoLoadedOnRestart=True,devtoolsLoadUnpacked=False)
    args.output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf8")
    print(json.dumps(result))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("directory","profile","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--chrome",default=r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    run(p.parse_args())
