"""Read a single request's SMS or email from the corresponding local test container."""
import argparse
import json
from pathlib import Path
from control import binding, compose


def receive(project, binaries, channel, request):
    if channel not in ("sms","email"):
        raise ValueError("choose sms or email")
    cid = compose(project,binaries,"ps","-q",channel)
    args = project.docker+["exec","-i",cid,"/usr/bin/python3","-B","/pair/inbox.py","read"]
    return json.loads(binding.stack.call(args,body=json.dumps({"op":"receive","request":request})))["code"]


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("installation",type=Path)
    p.add_argument("binaries",type=Path)
    p.add_argument("channel",choices=["sms","email"])
    p.add_argument("request")
    a=p.parse_args()
    project=binding.stack.Stack(json.loads((a.installation/"deployment.json").read_bytes()))
    print(receive(project,a.binaries,a.channel,a.request) or "no current message")
