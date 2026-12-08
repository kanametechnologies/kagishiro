"""Open the retained synthetic Owner profile using the original Windows user account."""
import argparse
import base64
import ctypes
from ctypes import wintypes
import getpass
import json
from pathlib import Path
import sys
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"core/infra/local/persistent-stack"))
from client import Client, FIELDS, profile_file
from stack import Stack


def dpapi(value, encrypt):
    # CurrentUser scope, UI forbidden. No PowerShell profile/module or child process is required.
    class Blob(ctypes.Structure):
        _fields_=[("size",wintypes.DWORD),("data",ctypes.c_void_p)]
    data=value.encode("utf8") if encrypt else base64.b64decode(value,validate=True)
    buffer=ctypes.create_string_buffer(data)
    source=Blob(len(data),ctypes.cast(buffer,ctypes.c_void_p))
    target=Blob()
    lib=ctypes.WinDLL("crypt32",use_last_error=True)
    action=lib.CryptProtectData if encrypt else lib.CryptUnprotectData
    action.argtypes=[ctypes.POINTER(Blob),ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,
                     ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(Blob)]
    action.restype=wintypes.BOOL
    if not action(ctypes.byref(source),None,None,None,None,1,ctypes.byref(target)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        content=ctypes.string_at(target.data,target.size)
        return base64.b64encode(content).decode("ascii") if encrypt else content.decode("utf8")
    finally:
        ctypes.memset(target.data,0,target.size)
        free=ctypes.WinDLL("kernel32").LocalFree
        free.argtypes=[ctypes.c_void_p]
        free.restype=ctypes.c_void_p
        free(target.data)


def client(folder):
    config=json.loads((folder/"install/deployment.json").read_bytes())
    password=dpapi((folder/"owner.dpapi").read_text(),False)
    profile, key=profile_file(folder/"owner.enc",password,config,False)
    api=Client(config,profile,key,config["caPem"])
    api.login(Stack(config).admin("codes"))
    return api


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["get","add","edit"])
    p.add_argument("folder",type=Path)
    p.add_argument("--item")
    a=p.parse_args()
    api=client(a.folder)
    known=json.loads((a.folder/"handoff.json").read_bytes())
    item=a.item or known["continuedItem"]
    if a.action=="get":
        print(json.dumps(api.read(item),ensure_ascii=False,indent=2))
        return
    previous=None
    if a.action=="add":
        item=str(uuid4())
    else:
        previous=api.read(item)["version"]
    fields={k:(getpass.getpass(k+": ") if k=="password" else input(k+": ")) for k in FIELDS}
    print(json.dumps(api.write(item,previous,fields),indent=2))


if __name__=="__main__":
    main()
