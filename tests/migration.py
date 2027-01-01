import sys,tempfile,zipfile,subprocess,hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import server
source=Path(sys.argv[1])
assert hashlib.sha256(source.read_bytes()).hexdigest()=='9bcd08e246a83b78459341293a295ca12abb30e8b2930ef019db430086a8c49d'
with tempfile.TemporaryDirectory() as d:
    zipfile.ZipFile(source).extract('HramServers/server.py',d)
    subprocess.run([sys.executable,'-c',"import server;s=server.Store('old.db');s.change('customers',None,dict(name='migration',enabled=True,expires=server.now()+1000))"],cwd=Path(d)/'HramServers',check=True)
    for _ in range(2):
        s=server.Store(Path(d)/'HramServers/old.db')
        a=s.report()['customers'][0]
        assert a['name']=='migration' and a['quota']==0 and a['team']==''
    print('PASS 1.0 -> 1.1 -> restart')
