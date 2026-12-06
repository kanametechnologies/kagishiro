"""Run inside a network-isolated Rancher container using the same policy class."""
import json
from pathlib import Path
import sys

sys.path.insert(0, "/policy")
from policy import DailyPolicy, Login


def main():
    state = DailyPolicy()
    start = 2010000000
    op = ("GET","https://fixture.invalid/items/synthetic")
    state.bind("first",Login("device-A","24h",start,None))
    state.bind("second",Login("device-B","boot",start,"observed-boot-A"))
    state.bind("third",Login("device-A","per-use",start+10,None))
    cases=[
        ("unrelated known boot first", "second","device-B","boot",start,"observed-boot-A","allow"),
        ("device A before deadline", "first","device-A","24h",start+86399,None,"allow"),
        ("wrong device with A session", "first","device-B","24h",start+86399,None,"new-login-required"),
        ("A reaches exact deadline", "first","device-A","24h",start+86400,None,"daily-mfa-expired"),
        ("B still in same known boot", "second","device-B","boot",start+86400,"observed-boot-A","allow"),
        ("third session uses own T", "third","device-A","per-use",start+86400,None,"allow"),
        ("B boot proof unavailable", "second","device-B","boot",start+86401,None,"boot-mfa-required"),
        ("old B session cannot reopen", "second","device-B","boot",start+86402,"observed-boot-A","new-login-required"),
        ("third exact deadline", "third","device-A","per-use",start+86410,None,"login-session-expired"),
    ]
    result=[]
    for label,sid,device,mode,now,boot,expected in cases:
        outcome=state.decide(sid,device,mode,now,boot,op)
        assert expected==outcome,label
        result.append(dict(label=label,session=sid,device=device,mode=mode,authorityTime=now,
                           expected=expected,actual=outcome))
    print(json.dumps(dict(story="SP05-03",scope="authority-only, independent session bindings",
                          environment="local network-isolated Rancher container",cases=result),indent=2))


if __name__ == "__main__":
    main()
