"""Offline packaging. Run in a clean reviewed source checkout."""
from pathlib import Path
import sys,zipfile,subprocess,hashlib,json
from hramctl import version,REPO
FILES=['VERSION','server.py','migrate.py','manage.py','checkout.py','bot.py','profile_node.py','node_agent.py','THIRD_PARTY.txt']+['public/'+x for x in ('app.js','index.html','portal.html','portal.js','style.css','icon.svg','qrcode.js')]
def build(root,out,key):
    v=(root/'VERSION').read_text().strip()
    version(v)
    out.mkdir()
    package=out/'panel.zip'
    with zipfile.ZipFile(package,'x',zipfile.ZIP_DEFLATED) as z:
        for name in FILES:
            source=root/name
            if source.resolve()!=root.resolve()/name:raise ValueError('symlink')
            z.write(source,name)
    data=package.read_bytes()
    m=out/'manifest.json'
    m.write_bytes(json.dumps(dict(format=1,repo=REPO,version=v,file=package.name,size=len(data),sha256=hashlib.sha256(data).hexdigest()),sort_keys=True).encode())
    subprocess.run(['openssl','pkeyutl','-sign','-rawin','-inkey',str(key),'-in',str(m),'-out',str(out/'manifest.sig')],check=True)
if __name__=='__main__':
    root=Path(__file__).resolve().parent
    key=Path(sys.argv[1]).resolve()
    if key.is_relative_to(root):sys.exit('Keep signing key outside repository')
    build(root,Path(sys.argv[2]),key)
