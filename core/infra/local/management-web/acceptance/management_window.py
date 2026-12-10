"""Chrome management-page navigation and screenshot observation for local acceptance."""
import base64
import hashlib
import json
from collections import Counter
from urllib.parse import urlsplit

from acceptance import Traffic, until
from browser import Protocol


class ObservedPipe:
    """Remember the last real directory request's in-memory tab proof for independent stale reads."""
    def __init__(self, pipe):
        self.pipe=pipe
        self.tabs={}
        self.origins=Counter()

    def readline(self):
        line=self.pipe.readline()
        if line:
            packet=json.loads(line)
            if packet.get("method")=="Network.requestWillBeSent":
                request=packet["params"]["request"]
                url=urlsplit(request['url'])
                if url.scheme in ('http','https'):
                    self.origins[url.scheme+'://'+url.netloc]+=1
                if request["url"].endswith("/management/devices"):
                    headers={k.lower():v for k,v in request["headers"].items()}
                    if "x-kagishiro-page" in headers:
                        self.tabs[packet["sessionId"]]=headers["x-kagishiro-page"]
        return line


class Window:
    def __init__(self,browser,target):
        self.browser=browser
        self.target=target
        if not isinstance(browser.proc.stdout,ObservedPipe):
            browser.proc.stdout=ObservedPipe(browser.proc.stdout)
        sid=browser.browser.call("Target.attachToTarget",{"targetId":target,"flatten":True})["sessionId"]
        self.pipe=Traffic(Protocol(browser.proc,sid))
        self.pipe.call("Network.enable")
        self.pipe.call("Emulation.setDeviceMetricsOverride",{"width":1040,"height":860,"deviceScaleFactor":1,"mobile":False})

    def js(self,expr):
        self.browser.tab=self.pipe
        return self.browser.js(expr)

    def tab_proof(self):
        return self.browser.proc.stdout.tabs.get(self.pipe.session)

    def visit(self,url):
        self.pipe.call("Page.navigate",{"url":url})
        until(lambda:self.js("document.readyState==='complete'&&location.origin+location.pathname==="+json.dumps(url.split("#")[0])),
              "page navigation",15)

    def state(self):
        return self.js("""(()=>({title:document.querySelector('h1')?.textContent,
            status:document.querySelector('#status')?.textContent,detail:document.querySelector('#details')?.hidden===false,
            scope:Object.fromEntries([...document.querySelectorAll('dd[data-field]')].map(e=>[e.dataset.field,e.textContent])),
            rows:[...document.querySelectorAll('#devices article')].map(e=>({...e.dataset,name:e.querySelector('strong').textContent})),
            passwordInputs:document.querySelectorAll('input[type=password]').length}))()""")

    def shot(self,path):
        self.pipe.call("Page.bringToFront")
        self.pipe.call("Emulation.setDeviceMetricsOverride",{"width":1040,"height":860,"deviceScaleFactor":1,"mobile":False})
        image=self.pipe.call("Page.captureScreenshot",{"format":"png","captureBeyondViewport":False,
            "clip":{"x":0,"y":0,"width":1040,"height":860,"scale":1}})
        path.write_bytes(base64.b64decode(image["data"]))
        return {"file":path.name,"sha256":hashlib.sha256(path.read_bytes()).hexdigest()}


def newtab(browser,url):
    target=browser.browser.call("Target.createTarget",{"url":"about:blank"})["targetId"]
    w=Window(browser,target)
    w.visit(url)
    return w
