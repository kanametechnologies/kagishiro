"""Rehearse recovery with real local Vault writers, an independent verifier, and a portable export."""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from urllib.request import urlopen

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from browser import Browser, until

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
DEST=ROOT/'core/infra/local/backup-destination'
RESTORE=ROOT/'clients/disaster-restore'
VERIFIER=ROOT/'core/infra/local/disaster-reader'


def module(name,file):
    spec=importlib.util.spec_from_file_location(name,file)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


events=module('accepted_events',ROOT/'tools/backup-events/verify.py')
package=module('restore_package',RESTORE/'package.py')
IMAGE=events.IMAGE
PY=events.PYTHON
wire=lambda v:json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
b64=lambda v:base64.b64encode(v).decode()
sha=lambda v:hashlib.sha256(v).hexdigest()


def run(*args,body=None,env=None):
    proc=subprocess.run(list(map(str,args)),input=wire(body) if body is not None else b'',
                        capture_output=True,env=env,timeout=120)
    if proc.returncode:
        raise RuntimeError(str(args[:3])+' '+proc.stderr.decode(errors='replace')[-700:])
    return proc.stdout.decode('utf-8').strip()


def mount(path,target):
    return {'type':'bind','source':str(path),'target':target,'read_only':True}


class Rehearsal:
    def __init__(self,folder,fmt,stack):
        self.format=fmt
        self.work=folder/fmt
        self.work.mkdir()
        self.project='kg-dr-'+secrets.token_hex(7)
        self.authority_port=events.random_port()
        self.authority='http://127.0.0.1:'+str(self.authority_port)
        self.web_port=events.random_port()
        self.web_origin='http://127.0.0.1:'+str(self.web_port)
        self.profile=self.work/'profile'
        self.profile.mkdir()
        self.static=self.work/'static'
        self.identity=self.work/'identity'
        self.policy=self.work/'policy'
        for directory in (self.static,self.identity,self.policy): directory.mkdir()
        self.source=events.Project(self.work,fmt,ROOT,events.random_port())
        self.source.overlay.write_text('{"services":{}}',encoding='utf-8')
        stack.callback(self.source.command,'down','--volumes')
        self.env={**os.environ,'KAGISHIRO_LOCAL_IMAGE':IMAGE,'SOURCE_ID':'pending','VAULT_ID':'pending'}
        self.compose_file=self.work/'restore-compose.json'
        base={'image':IMAGE,'pull_policy':'never','read_only':True,'cap_drop':['ALL'],
              'security_opt':['no-new-privileges:true'],'networks':['recovery']}
        services={
            'verifier':{**base,'command':[PY,'-B','/service/verifier.py'],'ports':[f'127.0.0.1:{self.authority_port}:8046'],
                        'volumes':[mount(VERIFIER,'/service'),mount(self.identity,'/identity'),mount(self.policy,'/authorization')]},
            'pages':{**base,'command':[PY,'-B','-m','http.server','8047','--directory','/web'],
                     'ports':[f'127.0.0.1:{self.web_port}:8047'],'volumes':[mount(self.static,'/web')]}
        }
        self.compose_file.write_bytes(wire({'services':services,'networks':{'recovery':{'driver':'bridge'}}}))
        assert not run('docker','volume','ls','-q','--filter','label=com.docker.compose.project='+self.project)
        stack.callback(self.compose,'down','--volumes')
        self.master=secrets.token_urlsafe(24)
        self.answers=[]
        self.plain=[]
        for version in (1,2,3):
            fields={k:k+'-'+secrets.token_hex(10) for k in ('title','username','password','site')}
            fields['site']='https://example.invalid/'+fields['site']
            attachment=secrets.token_bytes(275*version+3)
            self.plain.append(b64(attachment))
            self.answers.append({'fields':fields,'attachments':[{'name':'attachment-01','length':len(attachment),
                                  'sha256':sha(attachment)}]})
        self.oracle=[{'fields':{k:sha(v.encode()) for k,v in a['fields'].items()},'attachments':a['attachments']}
                     for a in self.answers]
        self.oracle_at=events.utc()
        (self.work/'expected-hashes.json').write_bytes(wire(self.oracle))
        self.evidence={'format':fmt,'project':self.project,'expectedBeforeWritesUtc':self.oracle_at,
                       'expectedBeforeWrites':self.oracle,'expectedLedgerSha256':sha(wire(self.oracle))}
        self.export=self.work/'portable'

    def compose(self,*args,body=None):
        return run('docker','compose','-p',self.project,'-f',DEST/'compose.yaml','-f',self.compose_file,
                   *args,body=body,env=self.env)

    def seed(self):
        p=self.source
        p.start()
        fields=[a['fields'] for a in self.answers]
        config={'format':self.format,'authority':self.authority}
        if self.format=='extension':
            self.build=self.work/'build'
            run(sys.executable,'-B',ROOT/'clients/shared/vault-editor/build.py',self.build,'--origin',p.origin,'--integrated')
            self.client=self.build/'chromium'
            package.install(self.client,config)
            spec={'binary':events.CHROME,'build':str(self.build),'origin':p.origin,'profile':str(self.profile),
                  'master':self.master,'versions':fields,'codes':p.admin('codes'),'pin':events.leaf_pin(p.trust,p.port),
                  'start':0,'end':3}
            seed=json.loads(run('node',ROOT/'tools/backup-events/browser.mjs',body=spec))
            self.client_origin=seed['origin']
            vault,key64=p.sql('SELECT vault,hex(envelope) FROM vaults')[0]
            raw=bytes.fromhex(p.sql('SELECT hex(public_key) FROM devices')[0][0])
            owner=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),raw)
            self.spki=b64(owner.public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo))
            wrap=bytes.fromhex(key64)
            self.evidence['registeredDevice']=seed['deviceJkt']
        else:
            self.client=self.static
            self.client_origin=self.web_origin
            package.install(self.client,config)
            seed=events.web_ui(p,self.profile,self.master,fields,0,3)
            header,=p.sql('SELECT header FROM vaults')[0]
            wrap=header.encode()
            vault=json.loads(header)['vault']
            self.spki=json.loads(header)['publicKey']
            self.compose('up','-d','pages')
            until(lambda:urlopen(self.web_origin+'/restore.html',timeout=2).status==200,'web reader')
        version_rows=p.sql('SELECT item_id,version,operation_id,hex(ciphertext) FROM item_versions ORDER BY version')
        item=version_rows[0][0]
        assert [r[1] for r in version_rows]==[1,2,3] and all(r[0]==item for r in version_rows)
        source=p.sql('SELECT source_id FROM item_backup_cut')[0][0]
        self.env.update(SOURCE_ID=source,VAULT_ID=vault)
        self.scope={'source':source,'vault':vault,'item':item}
        self.evidence.update(scope=self.scope,sourceProject=p.project,originalClient=seed,
                             originalSourceCommitIds=[r[2] for r in version_rows])
        with Browser(events.CHROME,self.profile,self.client if self.format=='extension' else None) as browser:
            if self.format=='extension': assert browser.origin==self.client_origin
            browser.visit(self.client_origin+'/restore.html')
            sidecar=browser.encrypt_attachments(self.scope,self.plain,self.master,
                                                json.loads(wrap) if self.format=='web' else None)
        self.evidence['retainedDevice']=sidecar['meta']
        if self.format=='extension':
            assert sidecar['meta']=={'device':seed['deviceJkt'],'ownerKeyExtractable':False,
                                      'deviceKeyExtractable':False,'itemIdsAfterClear':[]}
        self.compose('up','-d','--wait','destination','source','reader')
        previous=None
        receipts=[]
        for row,encrypted in zip(version_rows,sidecar['objects'],strict=True):
            _,v,op,encoded=row
            blobs={}
            refs=[]
            for kind,name,revision,raw in [('item',item,v,bytes.fromhex(encoded)),('keywrap','owner-slot',1,wrap),
                                            ('attachment','attachment-01',v,base64.b64decode(encrypted))]:
                digest=sha(raw);blobs[digest]=b64(raw)
                refs.append({'kind':kind,'name':name,'revision':revision,'size':len(raw),'sha256':digest})
            manifest={'schema':'kagishiro-backup-version-v1',**self.scope,'seq':v,'version':v,
                      'operation':op,'previous':previous,'objects':refs}
            script="""import sys,json,base64
from api import wire,checked,scope,BASELINE
data=json.load(sys.stdin);m=data['manifest']
for digest,blob in data['blobs'].items(): checked('PUT','/objects/'+digest,base64.b64decode(blob))
r=json.loads(checked('PUT','/versions/'+str(m['seq']),wire(m)))
out={'version':r['sha256']}
if m['seq']==1:
 out['baseline']=json.loads(checked('PUT','/baselines/1',wire({'schema':BASELINE,**scope(),'cut':1,'versions':[r['sha256']]})))['sha256']
print(json.dumps(out))"""
            response=json.loads(self.compose('exec','-T','source',PY,'-Bc',script,body={'manifest':manifest,'blobs':blobs}))
            previous=response['version'];receipts.append(previous)
            if v==1: self.baseline=response['baseline']
        self.evidence['signedManifests']=receipts
        public=self.compose('exec','-T','reader',PY,'-Bc',"import base64; print(base64.b64encode(open('/role/trust.pub','rb').read()).decode())")
        signer=ed25519.Ed25519PrivateKey.generate()
        (self.identity/'signer').write_bytes(signer.private_bytes(ser.Encoding.Raw,ser.PrivateFormat.Raw,ser.NoEncryption()))
        verifier_public=b64(signer.public_key().public_bytes(ser.Encoding.Raw,ser.PublicFormat.Raw))
        config.update(source=source,vault=vault,archivePublic=public,verifierPublic=verifier_public,
                      ownerSpki=self.spki,cut=1,baseline=self.baseline)
        package.install(self.client,config)
        (self.identity/'scope.json').write_bytes(wire({**self.scope,'ownerSpki':self.spki,'origin':self.client_origin}))
        self.set_status('active')
        self.evidence['pins']={'archiveSigner':sha(base64.b64decode(public)),'verifierSigner':sha(base64.b64decode(verifier_public)),
                              'enrolledPublicKey':sha(base64.b64decode(self.spki)),'baseline':self.baseline}

    def set_status(self,value):
        path=self.policy/'current.json'
        if value=='unavailable':
            path.unlink(missing_ok=True)
        else:
            tmp=self.policy/'current.tmp'
            tmp.write_bytes(wire({'key':self.spki,'status':value,'validUntil':int(time.time()*1000)+600000}))
            tmp.replace(path)

    def source_hash(self):
        volume=self.source.project+'_vault'
        result=run('docker','run','--pull=never','--rm','--network','none','--read-only','-v',volume+':/original:ro',
                   IMAGE,PY,'-Bc',"from pathlib import Path;import hashlib,json; print(json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in Path('/original').glob('*') if p.is_file()}))")
        return json.loads(result)

    def isolate(self):
        p=self.source
        p.command('down')
        self.compose('rm','-s','-f','source')
        assert not p.command('ps','-a','-q')
        assert not run('docker','ps','-q','--filter','volume='+p.project+'_vault')
        self.before_hash=self.source_hash()
        self.compose('exec','-T','reader',PY,'-B','reader.py','--export','/tmp/portable')
        # Read the reader's tmpfs inside its mount namespace (Docker cp can miss tmpfs mounts).
        files=json.loads(self.compose('exec','-T','reader',PY,'-Bc',
             "import json,base64;from pathlib import Path;d=Path('/tmp/portable');"
             "print(json.dumps({k.relative_to(d).as_posix():base64.b64encode(k.read_bytes()).decode() for k in d.rglob('*') if k.is_file()}))"))
        for relative,encoded in files.items():
            dest=(self.export/relative).resolve()
            if not dest.is_relative_to(self.export): raise ValueError('invalid export path')
            dest.parent.mkdir(exist_ok=True,parents=True)
            dest.write_bytes(base64.b64decode(encoded,validate=True))
        assert (self.export/'baselines/1.json').is_file()
        self.compose('up','-d','verifier')
        self.evidence['isolation']={'sourceContainers':0,'sourceVolumeMountedByRunningContainers':0,
                                   'sourceVolumeFilesBefore':self.before_hash,'portableExportAtUtc':events.utc()}
        topology={}
        for role in ('destination','reader','verifier',*(('pages',) if self.format=='web' else ())):
            cid=self.compose('ps','-q',role)
            info=json.loads(run('docker','inspect',cid))[0]
            mounts=[{'target':m['Destination'],'readWrite':m['RW'],'name':m.get('Name','bind')}
                    for m in info['Mounts']]
            assert all(m.get('name')!=p.project+'_vault' for m in mounts)
            topology[role]={'container':cid,'image':info['Image'],'network':info['HostConfig']['NetworkMode'],'mounts':mounts}
        self.evidence['isolation']['topology']=topology

    def variants(self,other):
        variants={}
        manifest=json.loads((self.export/'versions/3.json').read_bytes())['manifest']
        def obj(kind): return 'objects/'+next(r['sha256'] for r in manifest['objects'] if r['kind']==kind)
        for name,path in {'missing-increment':'versions/2.json','missing-attachment':obj('attachment'),
                          'missing-keywrap':obj('keywrap'),'object-integrity':obj('item'),
                          'archive-scope':'versions/3.json','signature-invalid':'versions/3.json'}.items():
            directory=self.work/name
            shutil.copytree(self.export,directory)
            changed=directory/path
            if name.startswith('missing-'): changed.unlink()
            elif name=='archive-scope': shutil.copyfile(other.export/path,changed)
            elif name=='signature-invalid':
                receipt=json.loads(changed.read_bytes())
                receipt['signature']=b64(bytes(64));changed.write_bytes(wire(receipt))
            else:
                data=bytearray(changed.read_bytes());data[-1]^=1;changed.write_bytes(data)
            variants[name]=directory
        return variants

    def verify(self,other):
        variants=self.variants(other)
        with Browser(events.CHROME,self.profile,self.client if self.format=='extension' else None) as browser:
            if self.format=='extension': assert browser.origin==self.client_origin
            browser.visit(self.client_origin+'/restore.html')
            initial=browser.js("({status:document.getElementById('status').textContent,local:Object.keys(localStorage),session:Object.keys(sessionStorage)})")
            assert initial=={'status':'鎖定','local':[],'session':[]}
            self.evidence.update(disasterClient=browser.version,initialState=initial)
            def target(v): return {'item':self.scope['item'],'version':v,'seq':v}
            self.evidence['AC01']=[browser.open_version(self.export,target(v),self.master,self.answers[v-1]) for v in (1,2,3)]
            rejected=[]
            for case,path in variants.items():
                result=browser.open_version(path,target(3),self.master)
                assert result['status']=='拒絕：'+case,result
                rejected.append({'case':case,**result})
            bad=browser.open_version(self.export,target(3),self.master+'-wrong')
            assert bad['status']=='拒絕：local-unlock'
            rejected.append({'case':'wrong-master',**bad})
            self.evidence['AC02']=rejected
            if self.format=='extension':
                results=[]
                for mode,reason in [('revoked','device-revoked'),('unavailable','authorization-unknown')]:
                    self.set_status(mode)
                    result=browser.open_version(self.export,target(3),self.master)
                    assert result['status']=='拒絕：'+reason,result
                    results.append({'policy':mode,**result})
                self.set_status('active')
                self.evidence['AC03']={'valid':browser.open_version(self.export,target(3),self.master,self.answers[2]),
                                       'refused':results}
            requests=browser.js("performance.getEntriesByType('resource').map(e=>e.name)")
            self.evidence['sourceOrLoginRequests']=sum(u.startswith(self.source.origin+'/') for u in requests)
            self.evidence['disasterAuthorityRequests']=sum(u.startswith(self.authority+'/') for u in requests)
            assert self.evidence['sourceOrLoginRequests']==0 and self.evidence['disasterAuthorityRequests']>0
        assert not self.source.command('ps','-a','-q')
        assert not run('docker','ps','-q','--filter','volume='+self.source.project+'_vault')
        after=self.source_hash()
        assert after==self.before_hash
        self.evidence['isolation']['sourceVolumeFilesAfter']=after
        self.evidence['sourceDeviceEnrollments']=self.evidence['sourceWrites']=self.evidence['oldSessionExchanges']=0


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('output',type=Path)
    args=parser.parse_args()
    if args.output.exists() or not __debug__: raise SystemExit('choose a fresh output path and enable assertions')
    engine=json.loads(run('docker','info','--format','{{json .}}'))
    assert 'rancher' in engine['Name'].lower() or 'rancher' in str(engine.get('OperatingSystem','')).lower()
    assert run('docker','image','inspect','--format','{{.Id}}',IMAGE)==events.IMAGE_ID
    report={'story':'SP04-06','startedUtc':events.utc(),'engine':engine['ServerVersion'],'image':events.IMAGE_ID}
    with tempfile.TemporaryDirectory(prefix='.kg-restore-',dir=ROOT) as workspace, ExitStack() as stack:
        samples=[Rehearsal(Path(workspace),fmt,stack) for fmt in ('extension','web')]
        for s in samples:
            print(s.format,'seeding genuine source',flush=True);s.seed();s.isolate()
        for s,other in [(samples[0],samples[1]),(samples[1],samples[0])]:
            print(s.format,'restoring and exercising failures',flush=True);s.verify(other)
        report['sources']={s.format:s.evidence for s in samples}
    for s in samples:
        assert not run('docker','volume','ls','-q','--filter','label=com.docker.compose.project='+s.project)
        assert not run('docker','volume','ls','-q','--filter','label=com.docker.compose.project='+s.source.project)
    sources=[*RESTORE.glob('*.*'),VERIFIER/'verifier.py',*HERE.glob('*.py'),HERE/'pipe.mjs',
             DEST/'store.py',DEST/'reader.py',ROOT/'clients/shared/vault-editor/keys.js',ROOT/'clients/local-web/login.js']
    report.update(stoppedTestProjects=True,finishedUtc=events.utc(),sourceSha256={str(p.relative_to(ROOT).as_posix()):
                  sha(p.read_bytes().replace(b'\r\n',b'\n')) for p in sources if p.suffix not in ('.md',)})
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x',encoding='utf-8') as out: json.dump(report,out,ensure_ascii=False,indent=2);out.write('\n')
    print('All AC passed for both source formats')


if __name__=='__main__': main()
