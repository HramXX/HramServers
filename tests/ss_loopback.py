import os,sys,secrets,tempfile,contextlib,subprocess,time,uuid,socket,json,threading
from pathlib import Path
from unittest.mock import patch
import hy2_loopback as hy,xray_loopback as x
from tuic_agent import TuicRunner
import hysteria_agent,server,node_agent,node_setup,hashlib,ssl,urllib.request,urllib.parse,base64,export_loopback
IP='127.0.0.1'

def datagram(port,target,length,allow=True):
    with socket.create_connection((IP,port),timeout=5) as tcp,socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
        tcp.sendall(b'\x05\x01\x00')
        assert x.recv_exact(tcp,2)==b'\x05\x00'
        tcp.sendall(b'\x05\x03\x00\x01'+bytes(6))
        r=x.recv_exact(tcp,10)
        assert r[:4]==b'\x05\x00\x00\x01'
        udp.settimeout(3)
        msg=os.urandom(length)
        udp.sendto(bytes(3)+b'\x01'+socket.inet_aton(IP)+target.to_bytes(2,'big')+msg,(IP,int.from_bytes(r[-2:],'big')))
        try:answer=udp.recv(4096)
        except socket.timeout:assert not allow,'UDP missing'
        else:assert allow and answer[10:]==msg+b'REPLY'

def main():
    wire='ss2022'
    binary,openssl,sing,meta=[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]]
    pin=json.loads((Path(__file__).resolve().parents[1]/'xray-pins.json').read_bytes())['linux-x86_64']
    digest='c23874c287c218c3371bb115a9e95d30fa722725899b7e1e11b3fcf3006b9a40' if os.name=='nt' else pin['binary']
    node_setup.check_binary(Path(binary),digest,pin['version'])
    with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
        d=Path(tmp);cert=d/'cert.pem';key=d/'key.pem'
        subprocess.run([openssl,'req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,DNS:localhost.localdomain','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
        s=server.Store(d/'test.db')
        s.init('qa',secrets.token_urlsafe(24))
        n=s.change('nodes',None,dict(name='UDP',host='localhost.localdomain',region='QA',enabled=True,port=x.port(),transport='aead',wire=wire))
        ids=[s.change('customers',None,dict(name=name,expires=server.now()+3600,enabled=True))['id'] for name in ('A','B')]
        srv=server.serve(s,0);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
        srv.socket=ctx.wrap_socket(srv.socket,server_side=True);srv.origin='https://localhost:'+str(srv.server_port)
        origin=x.http.server.ThreadingHTTPServer((IP,0),x.Origin)
        for h in [srv,origin]:
            threading.Thread(target=h.serve_forever,daemon=True).start()
            stack.callback(h.server_close);stack.callback(h.shutdown)
        urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert)))))
        client=node_agent.Client(srv.origin,n['id'],n['token'],str(cert))
        cfg=client.config()
        import bootstrap
        bootstrap.probe(srv.origin,cert)
        import node_join,types,test_join,release,io
        signing=d/'sign'
        subprocess.run([openssl,'genpkey','-algorithm','ED25519','-out',str(signing)],check=True)
        pem=subprocess.check_output([openssl,'pkey','-in',str(signing),'-pubout'])
        asset=release.join_script(test_join.ROOT,signing,pem)
        with patch.object(server,'JOIN',asset):
            verified=test_join.ui_pipe(srv.origin,cert,n['id'],node_setup.digest(asset))
            assert verified.returncode==0 and b'Ed25519 OK' in verified.stdout
        args=types.SimpleNamespace(id=n['id'],panel=srv.origin,ca=str(cert),tls_ca=None)
        stage=d/'stage'
        def activate(a,auth):
            assert a.sha256==pin['binary'] and not (a.cert or a.key or a.reality)
            a.sha256=digest # verified local platform fixture
            node_setup.stage(stage,a,auth[0],auth[1],Path(a.binary).read_bytes(),b'aead')
        with contextlib.ExitStack() as scope:
            def fake(o,k,**kw):return scope.enter_context(patch.object(o,k,**kw))
            factory=tempfile.TemporaryDirectory
            fake(node_join.tempfile,'TemporaryDirectory',side_effect=lambda **kw:factory(dir=d))
            fake(node_join.platform,'system',return_value='Linux')
            fake(node_join.platform,'machine',return_value='x86_64')
            fake(node_setup,'read_token',return_value=n['token'])
            current=fake(node_join,'existing',return_value=None)
            fake(node_join,'obtain',return_value=Path(binary).read_bytes())
            installed=fake(node_setup,'install',side_effect=activate)
            output=scope.enter_context(contextlib.redirect_stdout(io.StringIO()))
            node_join.enroll(args,node_setup.digest(pem))
            current.return_value=stage
            # Simulate Linux digest on repeat, restore native fixture for service startup.
            settings=stage/'settings.json'
            original=settings.read_bytes()
            settings.write_text(json.dumps(dict(json.loads(original),sha256=pin['binary'])))
            fake(subprocess,'run',return_value=types.SimpleNamespace(returncode=0))
            node_join.enroll(args,node_setup.digest(pem))
            settings.write_bytes(original)
            assert installed.call_count==1
            for value in [n['token'],cfg['master'],*[u['id'] for u in cfg['users']]]:
                assert value not in output.getvalue() and value not in str(vars(args))
        if os.name=='nt':(stage/'xray').rename(stage/'xray.exe')
        class Ready(BaseException):pass
        for ident in ids:s.action('customers',ident,'toggle',{})
        with patch.object(node_setup,'ROOT',stage),patch.object(node_setup,'DATA',d/'runtime'),patch.dict(os.environ,CREDENTIALS_DIRECTORY=str(stage/'private')),patch.object(sys,'argv',[]),patch.object(node_agent,'notify_ready',side_effect=Ready):
            try:node_setup.serve()
            except Ready:pass
            else:raise AssertionError('No readiness signal')
        for ident in ids:s.action('customers',ident,'toggle',{})
        print('PASS signed pipe, HTTPS, repeat, secrets and service startup')
        udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);udp.bind((IP,0))
        threading.Thread(target=hy.echo,args=(udp,),daemon=True).start()
        udpport=udp.getsockname()[1]
        render=node_agent.render_config
        def local(*args):
            v=render(*args)
            v['outbounds'][0]['settings']=dict(firewall=[dict(action='allow',network=network,ip=[IP+'/32'],port=str(port)) for network,port in [('tcp',origin.server_port),('udp',udpport)]]+[dict(action='block')])
            return v
        stack.enter_context(patch.object(node_agent,'render_config',local))
        runner=node_agent.Runner(binary,None,None,d/'state',listen=IP)
        stack.callback(runner.stop)
        def refresh():
            p=client.config();runner.apply(p);return p
        def url(i):
            with s.db() as db:secret=db.execute('select secret from customers where id=?',(ids[i],)).fetchone()[0]
            return srv.origin+'/s/'+secret
        def pair(i):
            with urllib.request.urlopen(url(i)) as r:u=urllib.parse.urlsplit(base64.b64decode(r.read()).decode())
            assert u.scheme=='ss' and u.username=='2022-blake3-aes-128-gcm'
            return urllib.parse.unquote(u.password)
        responses=[]
        def request(port,target,length):
            responses.append(len(x.fetch_socks(port,target)))
            datagram(port,udpport,length)
        def probe(password,length,ok=True):
            port=x.port()
            path=d/'client.json'
            path.write_text(json.dumps(dict(inbounds=[dict(listen=IP,port=port,protocol='socks',settings=dict(udp=True))],outbounds=[dict(protocol='shadowsocks',settings=dict(address=IP,port=cfg['port'],method='2022-blake3-aes-128-gcm',password=password))])))
            proc=subprocess.Popen([binary,'run','-config',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                time.sleep(.75);assert proc.poll() is None
                if ok:request(port,origin.server_port,length)
                else:
                    try:x.fetch_socks(port,origin.server_port)
                    except OSError:pass
                    else:raise AssertionError('revoked TCP')
                    datagram(port,udpport,length,False)
            finally:proc.terminate();proc.wait()
        a,b=pair(0),pair(1)
        assert a!=b and a.startswith(cfg['master']+':')
        refresh();probe(a,30);probe(b,50)
        for _ in range(2):
            runner.flush(client,cfg['revision'],'')
            usage={v['name']:(v['up'],v['down']) for v in s.report()['customers']}
            print(usage);assert usage=={'A':(84,responses[0]+35),'B':(104,responses[1]+55)}
        with s.db() as db:db.execute('UPDATE customers SET quota=? WHERE id=?',(sum(usage['A']),ids[0]))
        refresh();probe(a,30,False);probe(b,50)
        with s.db() as db:db.execute('UPDATE customers SET quota=0')
        refresh();probe(a,30)
        s.action('customers',ids[0],'toggle',{});refresh();probe(a,30,False)
        s.action('customers',ids[0],'toggle',{});s.action('customers',ids[0],'rotate',{})
        refresh();probe(a,30,False);probe(pair(0),30)
        print('PASS quota, suspension, customer rotation')
        old=pair(0)
        token=s.action('nodes',n['id'],'rotate',{})['token']
        client=node_agent.Client(srv.origin,n['id'],token,str(cert))
        runner.stop();refresh();probe(old,30,False);probe(pair(0),30)
        print('PASS master rotation and restart')
        export_loopback.exercise(url(0),wire,False,d,None,[binary,sing,meta],x.port(),origin.server_port,lambda p,o:request(p,o,30))
        runner.flush(client,'','')
        totals={v['name']:(v['up'],v['down']) for v in s.report()['customers']}
        assert len(responses)==9
        assert totals=={'A':(84*7,sum(responses)-responses[1]-responses[2]+35*7),'B':(208,responses[1]+responses[2]+110)},totals
        print('PASS cumulative including exports',totals)
        runner.stats_port=x.port()
        try:runner.flush(client,'','')
        except RuntimeError:assert runner.fault and runner.proc is None
        else:raise AssertionError('stats failure')
        print('PASS fail closed')
if __name__=='__main__':main()
