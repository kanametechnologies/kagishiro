"""Compare the shipped management predicates at either side of their exact expiry seconds."""
import json
from pathlib import Path
import sys
import argparse

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import owner

# This runs as a separate process in the isolated test backend. The running service clock and its sessions stay intact.
CHECK = """
import hashlib, json, secrets, sqlite3, sys
from pathlib import Path
sys.path.insert(0,'/chrome-stack')
import serve
m=serve.server_ui.management
source=Path('/mgmt/service.py').read_bytes()
installed=json.loads(Path('/management-public.json').read_bytes())
device=installed['binding']['device']
db=sqlite3.connect('file:/data/devices.sqlite?mode=ro',uri=True)
app=m.ManagementMixin()
app.management_device=device
request,page,tab,handle=[secrets.token_urlsafe(32) for _ in range(4)]
epoch=int(sys.argv[1])
app.pending={request:m.Pending(m.hashed(page),m.hashed(tab),epoch+m.CHALLENGE_SECONDS)}
app.admin_sessions={m.hashed(handle):(epoch+m.SESSION_SECONDS,m.hashed(tab))}
def result(fn,offset):
    app.now=lambda:epoch+offset
    try:
        fn()
        accepted=True
    except m.Denial:
        accepted=False
    return {'offset':offset,'clock':app.now(),'accepted':accepted}
res=dict(runtimeSourceSha256=hashlib.sha256(source).hexdigest(),clock='controlled in a separate process',
         publicDevice=device,epoch=epoch,
         challenge=[result(lambda:app.open_request(request),s) for s in (59,60)],
         session=[result(lambda:app.current(db,handle,tab),s) for s in (899,900)])
assert [r['accepted'] for r in res['session']]==[True,False]
assert [r['accepted'] for r in res['challenge']]==[True,False]
print(json.dumps(res))
"""


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("test_home",type=Path)
    parser.add_argument("output",type=Path)
    args=parser.parse_args()
    progress=json.loads((args.test_home/"observation-progress.json").read_bytes())["observations"]
    project=owner.stack.Stack(owner.read_state(args.test_home))
    assert progress["project"]==project.c["project"]
    epoch=progress["AC02"]["serverSession"]["issued"]
    result=json.loads(project.compose("exec","-T","backend","/usr/bin/python3","-Bc",CHECK,str(epoch)))
    result["project"]=project.c["project"]
    assert result["publicDevice"]==progress["AC01"]["device"]
    args.output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf8")
    print("Verified service-side exact boundaries with the original test handle and page binding.")
