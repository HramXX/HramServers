import os,sys,secrets,tempfile,contextlib,subprocess,time,uuid,socket,json,threading
from pathlib import Path
from unittest.mock import patch
import hy2_loopback as hy,xray_loopback as x
from tuic_agent import TuicRunner
import hysteria_agent,server,node_agent,node_setup,hashlib,ssl,urllib.request,urllib.parse,base64,export_loopback
IP='127.0.0.1'

def main():
    wire='pq'
    binary,openssl=[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]]
    pin=json.loads((Path(__file__).resolve().parents[1]/'xray-pins.json').read_bytes())['linux-x86_64']
    digest='c23874c287c218c3371bb115a9e95d30fa722725899b7e1e11b3fcf3006b9a40' if os.name=='nt' else pin['binary']
    node_setup.check_binary(Path(binary),digest,pin['version'])
    with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
        d=Path(tmp);cert=d/'cert.pem';key=d/'key.pem'
        subprocess.run([openssl,'req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,DNS:localhost.localdomain','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
        s=server.Store(d/'test.db')
        s.init('qa',secrets.token_urlsafe(24))
        n=s.change('nodes',None,dict(name='UDP',host='localhost.localdomain',region='QA',enabled=True,port=x.port(),transport='tls',wire=wire))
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
        args=types.SimpleNamespace(id=n['id'],panel=srv.origin,ca=str(cert),tls_ca=str(cert))
        stage=d/'stage'
        def activate(a,auth):
            assert a.sha256==pin['binary'] and a.cert and a.key
            a.sha256=digest # verified local platform fixture
            node_setup.stage(stage,a,auth[0],auth[1],Path(a.binary).read_bytes(),key.read_bytes())
        with contextlib.ExitStack() as scope:
            def fake(o,k,**kw):return scope.enter_context(patch.object(o,k,**kw))
            factory=tempfile.TemporaryDirectory
            fake(node_join.tempfile,'TemporaryDirectory',side_effect=lambda **kw:factory(dir=d))
            fake(node_join.platform,'system',return_value='Linux')
            fake(node_join.platform,'machine',return_value='x86_64')
            # Redirect only the system certificate root. Keep real file lookup and TLS checks.
            external=Path('/etc/letsencrypt/live')
            live=d/'live'
            folder=live/cfg['host']
            folder.mkdir(parents=True)
            node_setup.store(folder/'fullchain.pem',cert.read_bytes())
            node_setup.store(folder/'privkey.pem',key.read_bytes())
            def fixture_path(*parts):
                path=Path(*parts)
                return live if path==external else path
            fake(node_join,'Path',new=fixture_path)
            stat=Path.stat
            def guarded(path,*args,**kwargs):
                if path.is_relative_to(external):raise AssertionError('Access to host certificate directory')
                return stat(path,*args,**kwargs)
            fake(Path,'stat',new=guarded)
            fake(node_setup,'read_token',return_value=n['token'])
            current=fake(node_join,'existing',return_value=None)
            fake(node_join,'obtain',return_value=Path(binary).read_bytes())
            installed=fake(node_setup,'install',side_effect=activate)
            output=scope.enter_context(contextlib.redirect_stdout(io.StringIO()))
            node_join.enroll(args,node_setup.digest(pem))
            assert Path(args.cert)==(folder/'fullchain.pem').resolve()
            assert Path(args.key)==(folder/'privkey.pem').resolve()
            folder.rename(d/'offline')
            current.return_value=stage
            # Simulate Linux digest on repeat, restore native fixture for service startup.
            settings=stage/'settings.json'
            original=settings.read_bytes()
            settings.write_text(json.dumps(dict(json.loads(original),sha256=pin['binary'])))
            run=subprocess.run
            def service(cmd,*args,**kwargs):
                if cmd==['systemctl','is-active','--quiet',node_setup.UNIT.name]:
                    return types.SimpleNamespace(returncode=0)
                return run(cmd,*args,**kwargs)
            fake(subprocess,'run',side_effect=service)
            node_join.enroll(args,node_setup.digest(pem))
            assert Path(args.cert)==(stage/'chain.pem').resolve()
            assert Path(args.key)==(stage/'private/material').resolve()
            settings.write_bytes(original)
            assert installed.call_count==1
            for value in [n['token'],*[u['id'] for u in cfg['users']]]:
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
        render=node_agent.render_config
        def local(*args):
            v=render(*args)
            v['outbounds'][0]['settings']=dict(firewall=[dict(action='allow',network='tcp',ip=[IP+'/32'],port=str(origin.server_port)),dict(action='block')])
            return v
        stack.enter_context(patch.object(node_agent,'render_config',local))
        runner=node_agent.Runner(binary,cert,key,d/'runtime',listen=IP)
        stack.callback(runner.stop)
        def refresh():
            pair=node_agent.local_pq(binary,d/'runtime',client.token)
            assert pair['seed'] not in output.getvalue()
            runner.pq=pair['seed'];client.pq=pair['client'];client.version=pin['version'];client.runtime='running'
            p=client.config();runner.apply(p);runner.flush(client,p['revision'],'')
            return pair
        def profile(i):
            with s.db() as db:secret=db.execute('select secret from customers where id=?',(ids[i],)).fetchone()[0]
            url=srv.origin+'/s/'+secret
            with urllib.request.urlopen(url+'/xray') as r:cfg=json.load(r)
            with urllib.request.urlopen(url) as r:u=urllib.parse.urlsplit(base64.b64decode(r.read()).decode())
            v=cfg['outbounds'][0]
            assert v['settings']['encryption']==urllib.parse.parse_qs(u.query)['encryption'][0]=='mlkem768x25519plus.native.1rtt.'+client.pq
            assert u.username==v['settings']['id']
            v['settings']['address']=IP
            v['streamSettings']['tlsSettings']['certificates']=[dict(usage='verify',certificateFile=str(cert))]
            return cfg
        def probe(cfg,ok=True):
            port=x.port();cfg['inbounds'][0]['port']=port
            path=d/'profile.json';path.write_text(json.dumps(cfg))
            proc=subprocess.Popen([binary,'run','-config',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                time.sleep(.8);assert proc.poll() is None
                try:body=x.fetch_socks(port,origin.server_port)
                except OSError:assert not ok,'PQ tunnel failed'
                else:assert ok,'unwanted access';return len(body)
            finally:proc.terminate();proc.wait()
        pair=refresh();a,b=profile(0),profile(1)
        size=probe(a);probe(b);probe(b)
        for _ in range(2):
            runner.flush(client,cfg['revision'],'')
            usage={v['name']:(v['up'],v['down']) for v in s.report()['customers']}
            print(usage)
            assert usage=={'A':(54,size),'B':(108,size*2)}
        plain=profile(0);plain['outbounds'][0]['settings']['encryption']='none'
        probe(plain,False)
        wrong=profile(0)
        wrong['outbounds'][0]['settings']['encryption']='mlkem768x25519plus.native.1rtt.'+node_agent.local_pq(binary,d,secrets.token_urlsafe(32))['client']
        probe(wrong,False)
        print('PASS rejects none and wrong public key')
        with s.db() as db:db.execute('UPDATE customers SET quota=? WHERE id=?',(54+size,ids[0]))
        refresh();probe(a,False);probe(b)
        with s.db() as db:db.execute('UPDATE customers SET quota=0')
        refresh();probe(a)
        s.action('customers',ids[0],'toggle',{});refresh();probe(a,False)
        s.action('customers',ids[0],'toggle',{});s.action('customers',ids[0],'rotate',{})
        refresh();probe(a,False);probe(profile(0))
        runner.stop();assert pair==refresh();probe(b)
        print('PASS quota, reset, suspension, rotation and restart')
        token=s.action('nodes',n['id'],'rotate',{})['token']
        client=node_agent.Client(srv.origin,n['id'],token,str(cert))
        runner.stop();assert refresh()!=pair;probe(b,False);probe(profile(1))
        print('PASS node rotation')
if __name__=='__main__':main()
