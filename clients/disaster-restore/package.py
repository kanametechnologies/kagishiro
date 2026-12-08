"""Add the offline read page to a trusted extension copy, or build a separate local web reader."""
import json
import shutil
from pathlib import Path

HERE=Path(__file__).resolve().parent
CLIENTS=HERE.parent
SHARED=CLIENTS/'shared'


def install(directory, config):
    directory.mkdir(exist_ok=True, parents=True)
    if not config['authority'].startswith('http://127.0.0.1:') or not config['authority'].split(':')[-1].isdigit():
        raise ValueError('Expected a local verification endpoint')
    if config['format']=='web-device':
        from urllib.parse import urlsplit
        if not config.get('source') or not config.get('vault') or not isinstance(config.get('deviceAuthorities'),dict):
            raise ValueError('Missing pinned scope or device authorities')
        for url in config['deviceAuthorities'].values():
            loc=urlsplit(url)
            if loc.scheme!='http' or loc.hostname!='127.0.0.1' or not loc.port or url!=f'http://127.0.0.1:{loc.port}':
                raise ValueError('Expected a pinned loopback device authority')
        for name in ('prepare-device.html','prepare-device.js'):
            shutil.copyfile(HERE/name,directory/name)
        shutil.copyfile(SHARED/'vault-editor/profile.js',directory/'profile.js')
    for name in ('archive.js','read-grant.js','restore.js','restore.html'):
        shutil.copyfile(HERE/name,directory/name)
    shutil.copyfile(CLIENTS/'local-web/login.js',directory/'login.js')
    if config['format']=='extension':
        manifest=directory/'manifest.json'
        m=json.loads(manifest.read_bytes())
        csp=m['content_security_policy']['extension_pages']
        directives=csp.split(';')
        for i,directive in enumerate(directives):
            if directive.strip().startswith('connect-src '):
                for entry in (config['authority'],'blob:'):
                    if entry not in directives[i].split(): directives[i]+=' '+entry
        m['content_security_policy']['extension_pages']=';'.join(directives)
        if 'http://127.0.0.1/*' not in m['host_permissions']:
            m['host_permissions'].append('http://127.0.0.1/*')
        manifest.write_text(json.dumps(m,indent=2),encoding='utf-8')
    else:
        for src,name in [(SHARED/'first-enrollment-lab/vault.js','base.js'),
                 (SHARED/'vault-editor/keys.js','keys.js'),(SHARED/'local-transport/page.js','identity.js'),
                 (CLIENTS/'local-web/endpoint.js','endpoint.js'),(SHARED/'browser-envelope-lab/vendor/scrypt.js','scrypt.js')]:
            shutil.copyfile(src,directory/name)
    (directory/'restore-trust.js').write_text('export const trust = '+json.dumps(config)+';\n',encoding='utf-8')


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('trust_config',type=Path)
    args=parser.parse_args()
    install(args.directory,json.loads(args.trust_config.read_bytes()))
