"""Add a verified local CA only to a new trial Firefox profile using Firefox's bundled NSS."""
import ctypes as C
import os
from pathlib import Path
import ssl
import sys


def install(profile, firefox, pem):
    # NSS owns its database files. The caller passes an isolated profile, before Firefox starts.
    with os.add_dll_directory(str(firefox.parent)):
        nss = C.CDLL(str(firefox.parent/"nss3.dll"))
        ptr = C.c_void_p
        class Item(C.Structure):
            _fields_=[("type",C.c_uint),("data",ptr),("length",C.c_uint)]
        class Trust(C.Structure):
            _fields_=[("ssl",C.c_uint),("mail",C.c_uint),("object",C.c_uint)]
        def api(name, result, params):
            fn = getattr(nss,name)
            fn.restype,fn.argtypes=result,params
            return fn
        def check(ok, action):
            if not ok: raise RuntimeError("Firefox profile trust: "+action+" NSS "+str(api("PORT_GetError",C.c_int,[])()))
        check(api("NSS_InitReadWrite",C.c_int,[C.c_char_p])(b"sql:"+os.fsencode(profile))==0,"open")
        db=api("CERT_GetDefaultCertDB",ptr,[])()
        der=ssl.PEM_cert_to_DER_cert(pem)
        buf=C.create_string_buffer(der)
        item=Item(0,C.cast(buf,ptr),len(der))
        cert=api("CERT_NewTempCertificate",ptr,[ptr,C.POINTER(Item),C.c_char_p,C.c_int,C.c_int])(db,C.byref(item),None,0,1)
        check(cert,"decode")
        slot=api("PK11_GetInternalKeySlot",ptr,[])()
        check(slot,"key slot")
        if api("PK11_NeedUserInit",C.c_int,[ptr])(slot):
            check(api("PK11_InitPin",C.c_int,[ptr,C.c_char_p,C.c_char_p])(slot,None,b"")==0,"initialize new profile")
        check(api("PK11_Authenticate",C.c_int,[ptr,C.c_int,ptr])(slot,1,None)==0,"open profile key slot")
        check(api("PK11_ImportCert",C.c_int,[ptr,ptr,C.c_ulong,C.c_char_p,C.c_int])(slot,cert,0,b"Kagishiro trial CA",0)==0,"import")
        trust=Trust()
        stored=api("CERT_FindCertByDERCert",ptr,[ptr,C.POINTER(Item)])(db,C.byref(item))
        check(stored,"locate stored certificate")
        check(api("CERT_DecodeTrustString",C.c_int,[C.POINTER(Trust),C.c_char_p])(C.byref(trust),b"C,,")==0,"trust flags")
        check(api("CERT_ChangeCertTrust",C.c_int,[ptr,ptr,C.POINTER(Trust)])(db,stored,C.byref(trust))==0,"set trust")
        api("CERT_DestroyCertificate",None,[ptr])(stored)
        api("PK11_FreeSlot",None,[ptr])(slot)
        api("CERT_DestroyCertificate",None,[ptr])(cert)
        check(api("NSS_Shutdown",C.c_int,[])()==0,"close")


if __name__=="__main__":
    install(Path(sys.argv[1]),Path(sys.argv[2]),sys.stdin.read())
