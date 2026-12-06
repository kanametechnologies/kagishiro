"""Start a uniquely named loopback Rancher project or call its private management socket."""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/"tools/sprint04-trial"))
from stack import HERE, Stack, leaf_pin


class DailyStack(Stack):
    def command(self, *args, body=None):
        src = ROOT/"core/auth/daily-policy"
        self.env.update(KAGISHIRO_DAILY_SRC=str(src), KAGISHIRO_DAILY_ACCEPTANCE="1")
        overlay = ("-f",str(src/"controls.yaml")) if self.project.startswith("kg-handoff-") else ()
        return self.run("docker","compose","-p",self.project,"-f",str(HERE/"compose.yaml"),
                        "-f",str(HERE/"trial.yaml"),"-f",str(src/"compose.yaml"),*overlay,*args,body=body)

    def control(self, op, body):
        remote = """import json,sys,socket,http.client
c=http.client.HTTPConnection('localhost',timeout=8)
c.sock=socket.socket(socket.AF_UNIX)
c.sock.connect('/tmp/owner.sock')
c.request('POST','/'+sys.argv[1],sys.stdin.buffer.read(),{'Content-Type':'application/json'})
r=c.getresponse()
assert r.status==200, r.status
print(r.read().decode())
"""
        return json.loads(self.command("exec","-T","backend","/usr/bin/python3","-Bc",remote,op,body=body))


def main():
    image, port, project, op = sys.argv[1:]
    assert re.fullmatch(r"kg-(?:daily|handoff)-[0-9a-f]{16}",project) and 1024 <= int(port) <= 65535
    s = DailyStack(image,int(port))
    s.project = project
    if op == "start":
        assert not s.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+project)
        s.command("up","-d","--wait","--wait-timeout","50")
        t=s.admin("trust")
        return {**t,"spki":leaf_pin(t,int(port)),"topology":s.topology(),
                "docker":s.run("docker","version","--format","{{.Server.Version}}")}
    if op == "end":
        s.command("down","--volumes")
        assert not s.run("docker","volume","ls","-q","--filter","label=com.docker.compose.project="+project)
        return {"removed":True}
    if op in ("disconnect", "reconnect"):
        if op == "disconnect":
            s.command("stop","gateway")
        else:
            s.command("up","-d","--wait","gateway")
        return {"loopbackEdge":op}
    assert op in ("codes","daily-config","daily-evidence","daily-provision") or (
        project.startswith("kg-handoff-") and op in ("policy-fixture","policy-inbox","policy-authorize-upgrade","policy-evidence"))
    return s.control(op,json.load(sys.stdin))


if __name__=="__main__":
    print(json.dumps(main()))
