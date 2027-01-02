import tempfile,subprocess,sys,os,socket,time,urllib.request
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import server,secrets
with tempfile.TemporaryDirectory() as d:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        port=str(sock.getsockname()[1])
    url='http://127.0.0.1:'+port
    password=secrets.token_urlsafe(24)
    key=Path(d)/'mock.key';key.write_bytes(secrets.token_bytes(32));key.chmod(0o600)
    s=server.Store(Path(d)/'qa.db',key.read_bytes())
    s.init('qa',password)
    reports=[]
    def populate():
        for name,days,price,desc in [('Start',30,19900,'Базовая подписка'),('Plus',90,49900,'Три месяца'),('Year',365,149900,'Годовой доступ')]:
            s.change('plans',None,dict(name=name,days=days,price=price,description=desc))
        plans=s.report()['plans']
        for i,name in enumerate(['QA '+str(i) for i in range(12)]):
            u=s.change('customers',None,dict(name=name,email='',plan=plans[i%3]['id'],expires=server.now()+(i*5-7)*86400,enabled=i!=5,note='Тестовая запись'))
            if i%2==0:s.change('ledger',None,dict(customer=u['id'],amount=plans[i%3]['price'],note='Тестовая операция'))
        for name,region,hostname in [('North 01','Хельсинки','north.example.invalid'),('West 01','Франкфурт','west.example.invalid'),('East 01','Варшава','east.example.invalid')]:
            s.change('nodes',None,dict(name=name,region=region,host=hostname,port=443,enabled=True,wire=dict(North="vision",East="grpc",West="xhttp")[name.split()[0]]))
        s.change('nodes',None,dict(name='Alpha',host='alpha.example.invalid',port=443,region='QA',enabled=True,wire='vmess'))
        s.change('nodes',None,dict(name='Beta',host='beta.example.invalid',port=443,region='QA',enabled=True,wire='trojan',transport='reality',sni='qa.example.invalid',pub=secrets.token_urlsafe(32),sid=secrets.token_hex(8)))
        s.change('nodes',None,dict(name='UDP 01',host='udp.example.invalid',port=443,region='QA',enabled=True,wire='hy2'))
        s.change('nodes',None,dict(name='TUIC 01',host='tuic.example.invalid',port=443,region='QA',enabled=True,wire='tuic'))
        s.change('nodes',None,dict(name='AnyTLS 01',host='existing-anytls.example.invalid',port=8443,region='QA',enabled=True,wire='anytls'))
        s.change('nodes',None,dict(name='Secure 01',host='existing-ss.example.invalid',port=8443,region='QA',enabled=True,wire='ss2022',transport='aead'))
        pq=s.change('nodes',None,dict(name='PQ lab',host='existing-pq.example.invalid',port=8443,region='QA',enabled=True,wire='pq',transport='tls'))
        # Synthetic public field only. Actual key generation and TLS traffic are in pq_loopback.
        reports.append((pq,u['id']))
        s.node_sync(pq['id'],pq['token'],dict(binary='26.12.31',runtime='idle',pq=secrets.token_urlsafe(1184)))
        # Leave the node offline so the empty online filter is deterministic.
        with s.db() as c:c.execute('UPDATE nodes SET heartbeat=0 WHERE id=?',(pq['id'],))
    populate()
    import release,zipfile
    signing=Path(d)/'ephemeral'
    subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(signing)],check=True)
    release.build(Path(__file__).resolve().parents[1],Path(d)/'release',signing)
    signing.unlink()
    with zipfile.ZipFile(Path(d)/'release/panel.zip') as package:package.extractall(Path(d)/'panel')
    proc=subprocess.Popen([sys.executable,str(Path(d)/'panel/server.py'),'--db',str(Path(d)/'qa.db'),'--port',port,'--billing-lab-key',str(key)])
    try:
        for i in range(60):
            if proc.poll()!=None:raise RuntimeError('server exited')
            try:urllib.request.urlopen(url).close();break
            except OSError:time.sleep(.15)
        import json
        pq,cid=reports[0]
        payload=dict(traffic=[dict(customer=cid,run=server.uid(),up=321,down=654)])
        with urllib.request.urlopen(urllib.request.Request(url+'/api/node/'+pq['id']+'/report',data=json.dumps(payload).encode(),headers={'Authorization':'Bearer '+pq['token'],'Content-Type':'application/json'})) as response:
            assert response.status==200
        with s.db() as c:c.execute('UPDATE nodes SET heartbeat=0 WHERE id=?',(pq['id'],))
        subprocess.run(['node','tests/browser.cjs'],env=dict(os.environ,GRID_URL=url,HIST_NODE=pq["id"],HIST_USER=cid,GRID_PASSWORD=password),check=True,timeout=180)
    finally:proc.terminate();proc.wait()
