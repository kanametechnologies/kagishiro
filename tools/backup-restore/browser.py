"""Drive a dedicated local Chrome profile. Only return digests and counts in the evidence."""
import base64
import hashlib
import json
import subprocess
import time
from contextlib import suppress
from pathlib import Path


def until(fn, why, seconds=30):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        try:
            value=fn()
            if value: return value
        except (OSError,ValueError,IndexError):
            pass
        time.sleep(.05)
    raise RuntimeError(why)


class Protocol:
    def __init__(self, proc, session=None):
        self.process=proc
        self.session=session
        self.serial=0

    def call(self, method, args=None):
        self.serial+=1
        packet={'id':self.serial,'method':method,'params':args or {}}
        if self.session: packet['sessionId']=self.session
        self.process.stdin.write(json.dumps(packet)+'\n')
        self.process.stdin.flush()
        while True:
            line=self.process.stdout.readline()
            if not line: raise RuntimeError('Chrome pipe closed')
            result=json.loads(line)
            if result.get('id')==self.serial:
                if 'error' in result: raise RuntimeError(method+' '+result['error']['message'])
                return result['result']


class Browser:
    def __init__(self, binary, profile, extension=None, pinned_spki=None):
        self.binary,self.profile,self.extension=binary,Path(profile),extension
        self.pinned_spki=pinned_spki

    def __enter__(self):
        args=[self.binary,'--headless=new','--no-first-run','--disable-background-networking',
              '--disable-background-timer-throttling','--disable-renderer-backgrounding',
              '--disable-component-update','--disable-sync','--no-proxy-server','--disable-default-apps',
              '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1',
              '--remote-debugging-pipe','--user-data-dir='+str(self.profile),'about:blank']
        args.insert(1,'--enable-unsafe-extension-debugging' if self.extension else '--disable-extensions')
        if self.pinned_spki:
            args.insert(1,'--ignore-certificate-errors-spki-list='+self.pinned_spki)
        self.proc=subprocess.Popen(['node',str(Path(__file__).with_name('pipe.mjs')),*args],stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE,text=True,encoding='utf-8')
        self.browser=Protocol(self.proc)
        self.version=self.browser.call('Browser.getVersion')['product']
        if self.extension:
            ext=self.browser.call('Extensions.loadUnpacked',{'path':str(self.extension)})
            self.origin='chrome-extension://'+ext['id']
        t=self.browser.call('Target.createTarget',{'url':'about:blank'})
        session=self.browser.call('Target.attachToTarget',{'targetId':t['targetId'],'flatten':True})
        self.tab=Protocol(self.proc,session['sessionId'])
        return self

    def __exit__(self,*_):
        try:
            with suppress(OSError,RuntimeError): self.browser.call('Browser.close')
        finally:
            with suppress(OSError): self.proc.stdin.close()
            try: self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired: self.proc.terminate();self.proc.wait(timeout=10)

    def visit(self, url):
        self.tab.call('Page.navigate',{'url':url})
        self.tab.call('Page.bringToFront')
        until(lambda:self.js('document.readyState==="complete" && location.href==='+json.dumps(url)),'page load')

    def js(self, expr):
        result=self.tab.call('Runtime.evaluate',{'expression':expr,'returnByValue':True,'awaitPromise':True})
        if 'exceptionDetails' in result:
            raise RuntimeError('browser: '+result['exceptionDetails'].get('exception',{}).get('description','exception'))
        return result['result'].get('value')

    def attach_dir(self, directory):
        self.tab.call('Page.bringToFront')
        node=self.tab.call('DOM.getDocument')['root']['nodeId']
        target=self.tab.call('DOM.querySelector',{'nodeId':node,'selector':'#archive'})['nodeId']
        self.tab.call('DOM.setFileInputFiles',{'nodeId':target,'files':[str(directory)]})
        try:
            until(lambda:self.js("document.getElementById('archive').files.length"),'directory enumeration',3)
            return 'native-directory'
        except RuntimeError:
            # Some headless Chrome runs leave the CDP directory enumeration empty. Select the
            # same real files with a temporary native multi-file input, restoring their paths.
            paths=sorted(p for p in directory.rglob('*') if p.is_file())
            self.js("""(()=>{const pick=document.createElement('input');pick.type='file';
              pick.multiple=true;pick.id='driverFiles';document.body.append(pick);})()""")
            individual=self.tab.call('DOM.querySelector',{'nodeId':node,'selector':'#driverFiles'})['nodeId']
            self.tab.call('DOM.setFileInputFiles',{'nodeId':individual,'files':[str(p) for p in paths]})
            rel=[directory.name+'/'+p.relative_to(directory).as_posix() for p in paths]
            count=self.js("""(names=>{const input=document.getElementById('driverFiles'), transfer=new DataTransfer();
                for (const [i,file] of Array.from(input.files).entries()){
                  if(file.name!==names[i].split('/').at(-1))throw Error('file list order');
                  transfer.items.add(file);
                }
                const field=document.getElementById('archive');field.files=transfer.files;input.remove();
                Array.from(field.files).forEach((f,i)=>Object.defineProperty(f,'webkitRelativePath',{value:names[i]}));
                return Array.from(field.files).filter((f,i)=>f.webkitRelativePath===names[i]).length;
              })("""+json.dumps(rel)+")")
            assert count==len(paths)
            return 'native-files-with-export-paths'

    def open_version(self, directory, target, password, oracle=None):
        selection=self.attach_dir(directory)
        inputs={**target,'master':password}
        started=time.monotonic_ns()
        self.js('(()=>{const get=k=>document.getElementById(k);for(const [k,v] of Object.entries('+
                json.dumps(inputs)+')) get(k).value=v;get("open").click();return true})()')
        status=until(lambda:self.js("(()=>{const t=document.getElementById('status').textContent;return "+
                        "t.startsWith('拒絕')||t.startsWith('已唯讀') ? t : null})()"),'read result')
        elapsed=time.monotonic_ns()-started
        details=self.js("""(async()=>{const get=k=>document.getElementById(k);
          const fields=Object.fromEntries(['title','site','username','password'].map(k=>[k,get(k).textContent]));
          const attachments=[];
          for(const a of get('attachments').querySelectorAll('a')){
            const bytes=await (await fetch(a.href)).arrayBuffer();
            const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
            attachments.push({name:a.download,length:bytes.byteLength,sha256:Array.from(hash,x=>x.toString(16).padStart(2,'0')).join('')});
          }
          return {fields,attachments,visible:!get('details').hidden,masterCleared:get('master').value===''};})()""")
        fields=details.pop('fields')
        out={**target,'selection':selection,'status':status,'restoreNs':elapsed,**details,
             'fieldsDelivered':sum(bool(v) for v in fields.values())}
        assert details['masterCleared']
        if oracle:
            assert details['visible'] and fields==oracle['fields'] and details['attachments']==oracle['attachments'], status
            out['fieldHashes']={k:hashlib.sha256(v.encode()).hexdigest() for k,v in fields.items()}
            self.js("document.getElementById('close').click()")
        else:
            assert not details['visible'] and out['fieldsDelivered']==0 and details['attachments']==[], status
        out['afterClose']=self.js("""(()=>{const get=k=>document.getElementById(k);return {
           fields:['title','site','username','password'].filter(k=>get(k).textContent!=='').length,
           attachments:get('attachments').children.length, visible:!get('details').hidden,
           selectedFiles:get('archive').files.length};})()""")
        assert out['afterClose']=={'fields':0,'attachments':0,'visible':False,'selectedFiles':0}
        return out

    def encrypt_attachments(self, config, versions, master, web_header):
        spec=json.dumps({'scope':config,'versions':versions,'master':master,'header':web_header})
        job="""(async spec=>{
          globalThis.drStage='import-codec';
          const {base64,un64,attachmentCrypt}=await import('./archive.js');
          let key,meta={};
          if(spec.header) key=(await (await import('./login.js')).unlock(spec.header,spec.master)).key;
          else {
            globalThis.drStage='open-profile';
            const {loadProfile,itemIds}=await import('./profile.js');
            const p=await loadProfile();
            globalThis.drStage='unwrap-key';
            key=await (await import('./keys.js')).unlockVault(spec.master,p);
            meta.device=(await (await import('./identity.js')).publicIdentity(p.device)).jkt;
            meta.ownerKeyExtractable=p.ownerMaterial.extractable;
            meta.deviceKeyExtractable=p.device.privateKey.extractable;
            globalThis.drStage='clear-index';
            const db=await new Promise((yes,no)=>{const r=indexedDB.open('kagishiro-local-vault-v1');
              r.onsuccess=()=>yes(r.result);r.onerror=no;});
            await new Promise((yes,no)=>{const tx=db.transaction('itemIds','readwrite');tx.oncomplete=yes;tx.onerror=no;
              tx.objectStore('itemIds').clear();});
            db.close();meta.itemIdsAfterClear=await itemIds();
          }
          const objects=[];
          globalThis.drStage='encrypt-attachment';
          for (const [i,v] of spec.versions.entries()){
            const version=i+1, scope={...spec.scope,version};
            const ref={name:'attachment-01',revision:version};
            objects.push(base64(await attachmentCrypt('encrypt',key,scope,ref,un64(v))));
          }
          return {objects,meta};})("""+spec+")"
        self.js(job+".then(value=>globalThis.drResult={value},e=>globalThis.drResult={error:e.message});true")
        try: outcome=until(lambda:self.js('globalThis.drResult??null'),'prepare attachment')
        except RuntimeError as error: raise RuntimeError('fixture stage '+str(self.js('globalThis.drStage'))) from error
        if 'error' in outcome: raise RuntimeError('browser fixture: '+outcome['error'])
        return outcome['value']
