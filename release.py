"""Offline packaging. Run in a clean reviewed source checkout."""
from pathlib import Path
import io,sys,zipfile,subprocess,hashlib,json
from hramctl import version,REPO
FILES=['mfa.py','tuic_agent.py','hysteria_agent.py','client_formats.py','billing.py','access.py','VERSION','server.py','migrate.py','manage.py','checkout.py','bot.py','profile_node.py','node_agent.py','LICENSE','THIRD_PARTY.txt']+['public/'+x for x in ('cabinet.css','cabinet.js','cabinet.html','app.js','index.html','portal.html','portal.js','style.css','icon.svg','qrcode.js')]
UNITS=['hramservers.service','hramservers-recover.service','hramservers-update.service','hramservers-update.timer']
SOURCE=FILES+['tests/device_meter.py','tests/device_loopback.py','tests/test_mfa.py','tests/pq_loopback.py','tests/ss_loopback.py','tests/test_tuic.py','tests/tuic_loopback.py','tests/hy2_loopback.py','tests/test_hy2.py','tests/test_protocols.py','tests/export_loopback.py','tests/test_exports.py','tests/profile_matrix.py','tests/test_profiles.py','node_join.py','xray-pins.json','tests/test_join.py','bootstrap.py','EXPERT.md','ROADMAP.md','tests/test_bootstrap.py','tests/fixture_release.py','BILLING.md','lab_provider.py','lab_chat.py','tests/test_billing.py','ACCESS.md','tests/test_access.py','node_setup.py','NODE.md','linux/hramnode.service','tests/test_node.py','hramctl.py','launch.py','install.sh','uninstall.sh','lifecycle.py','release.py','import_db.py','README.md','QA.md','CHANGELOG.md','RELEASE.md','.gitignore','.gitattributes','.github/workflows/ci.yml']+['linux/'+f for f in ['hramctl',*UNITS]]+['tests/'+f for f in ('browser.cjs','e2e.py','test_integration.py','test_updates.py','test_lifecycle.py','xray_loopback.py')]
def source_zip(root):
    data=io.BytesIO()
    if hashlib.sha256((root/'LICENSE').read_bytes()).hexdigest()!='8486a10c4393cee1c25392769ddd3b2d6c242d6ec7928e1414efff7dfb2f07ef':raise ValueError('Invalid LICENSE')
    if not (root/'THIRD_PARTY.txt').read_bytes().strip():raise ValueError('Missing QR notice')
    with zipfile.ZipFile(data,'w',zipfile.ZIP_DEFLATED) as z:
        for name in sorted(SOURCE):
            path=root/name
            if path.resolve()!=root.resolve()/name or not path.is_file():raise ValueError(name)
            z.write(path,name)
    return data.getvalue()

def header(root):
    script='''#!/bin/bash
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset PYTHONPATH PYTHONHOME
cd /
command -v python3 >/dev/null || { echo 'Нужен python3 3.11+' >&2; exit 1; }
python3 -IB -X utf8 - "$@" <<'HRAM_BOOTSTRAP'
'''
    code=(root/'bootstrap.py').read_text(encoding='utf8')
    return script+code

def render(root,v,pem,url):
    return (header(root)+'\nentry('+repr(v)+','+repr(pem)+','+repr(url)+')\nHRAM_BOOTSTRAP\n').encode()

def join_script(root,key,pem):
    import tempfile,base64
    data=io.BytesIO()
    with zipfile.ZipFile(data,'w',zipfile.ZIP_DEFLATED) as z:
        for name in ('bootstrap.py','node_join.py','xray-pins.json','node_setup.py','node_agent.py','hysteria_agent.py','tuic_agent.py','VERSION','LICENSE','THIRD_PARTY.txt','linux/hramnode.service'):
            if (root/name).resolve()!=root.resolve()/name:raise ValueError(name)
            z.write(root/name,name)
    with tempfile.TemporaryDirectory() as d:
        bundle=Path(d)/'node.zip'
        bundle.write_bytes(data.getvalue())
        sig=subprocess.check_output(['openssl','pkeyutl','-sign','-rawin','-inkey',str(key),'-in',str(bundle)])
    return (header(root)+'\njoin_entry('+repr(pem)+','+repr(base64.b64encode(data.getvalue()))+','+repr(base64.b64encode(sig))+')\nHRAM_BOOTSTRAP\n').encode()

def build(root,out,key):
    v=(root/'VERSION').read_text().strip()
    version(v)
    out.mkdir()
    pem=subprocess.check_output(['openssl','pkey','-in',str(key),'-pubout'])
    package=out/'panel.zip'
    with zipfile.ZipFile(package,'x',zipfile.ZIP_DEFLATED) as z:
        z.writestr('source.zip',source_zip(root))
        z.writestr('join.sh',join_script(root,key,pem))
        for name in FILES:
            source=root/name
            if source.resolve()!=root.resolve()/name:raise ValueError('symlink')
            z.write(source,name)
    data=package.read_bytes()
    m=out/'manifest.json'
    m.write_bytes(json.dumps(dict(format=1,repo=REPO,version=v,file=package.name,size=len(data),sha256=hashlib.sha256(data).hexdigest()),sort_keys=True).encode())
    subprocess.run(['openssl','pkeyutl','-sign','-rawin','-inkey',str(key),'-in',str(m),'-out',str(out/'manifest.sig')],check=True)
    url='https://github.com/'+REPO+'/releases/download/v'+v+'/'
    (out/'install.sh').write_bytes(render(root,v,pem,url))
if __name__=='__main__':
    root=Path(__file__).resolve().parent
    key=Path(sys.argv[1]).resolve()
    if key.is_relative_to(root):sys.exit('Keep signing key outside repository')
    build(root,Path(sys.argv[2]),key)
