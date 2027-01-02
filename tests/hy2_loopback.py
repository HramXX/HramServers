"""Only loopback. Supply Hysteria, OpenSSL, sing-box and mihomo executables."""
import base64,contextlib,hashlib,json,os,socket,ssl,subprocess,sys,tempfile,threading,time,urllib.request,urllib.parse
from pathlib import Path
from unittest.mock import patch
import xray_loopback as x, export_loopback
import server,node_agent,node_setup,hysteria_agent

IP='127.0.0.1'
def udpport():
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.bind((IP,0));return s.getsockname()[1]

def echo(sock):
    try:
        while True:
            b,peer=sock.recvfrom(2048)
            sock.sendto(b+b'REPLY',peer)
    except OSError:pass

def main(devices=None):
    binary,openssl,sing,meta=[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]]
    pins=['a7d5d91c9ebdb3e20415cb3baadb76d5c3a64ec44674c48bc843ac4d4fa7edf8',
          'a6cef9c2aea0d2bfa6497e21b84ef2405cef0304183e668a5f598309e8b55978',
          'b52a72e207ada0074425e75e7bdf8c0cfdf30d5db507a6d9bc52acd7efa1a74b']
    if os.name=='nt':assert [hashlib.sha256(Path(b).read_bytes()).hexdigest() for b in [binary,sing,meta]]==pins
    node_setup.check_binary(Path(binary),pins[0] if os.name=='nt' else node_setup.HY2['binary'],'2.14.2','hysteria')
    with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
        d=Path(tmp);cert=d/'cert.pem';key=d/'key.pem'
        subprocess.run([openssl,'req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,DNS:localhost.localdomain','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
        s=server.Store(d/'test.db')
        n=s.change('nodes',None,dict(name='UDP',host='localhost.localdomain',region='QA',enabled=True,port=udpport(),wire='hy2'))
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
        # Exercise the managed service without opening a non-loopback listener.
        import types
        stage=d/'installed'
        args=types.SimpleNamespace(panel=srv.origin,id=n['id'],ca=cert,cert=cert,tls_ca=cert,reality=None,
                                   version='2.14.2',sha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest())
        node_setup.stage(stage,args,n['token'],cfg,Path(binary).read_bytes(),key.read_bytes())
        if os.name=='nt':(stage/'hysteria').rename(stage/'hysteria.exe')
        class Ready(BaseException):pass
        with s.db() as db:db.execute('UPDATE nodes SET enabled=0')
        with patch.object(node_setup,'ROOT',stage),patch.object(node_setup,'DATA',d/'state'),patch.dict(os.environ,CREDENTIALS_DIRECTORY=str(stage/'private')),patch.object(sys,'argv',[]),patch.object(node_agent,'notify_ready',side_effect=Ready):
            try:node_setup.serve()
            except Ready:pass
            else:raise AssertionError('No ready notification')
        state=s.report()['nodes'][0]
        assert state['binary']=='2.14.2' and state['runtime']=='disabled'
        with s.db() as db:db.execute('UPDATE nodes SET enabled=1')
        assert client.config()==cfg
        print('PASS service entry, binary version, certificate, HTTPS and idle report')
        sock=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM));sock.bind((IP,0))
        threading.Thread(target=echo,args=(sock,),daemon=True).start()
        target=sock.getsockname()[1]
        def url(i):
            with s.db() as db:secret=db.execute('SELECT secret FROM customers WHERE id=?',(ids[i],)).fetchone()[0]
            return srv.origin+'/s/'+secret
        def link(i):
            with urllib.request.urlopen(url(i),timeout=5) as r:return urllib.parse.urlsplit(base64.b64decode(r.read()).decode())
        def probe(u,size,allow=True):
            port=udpport()
            profile=dict(server=f'{IP}:{u.port}',auth=u.username+':'+u.password,tls=dict(sni=u.hostname,ca=str(cert)),
                         udpForwarding=[dict(listen=f'{IP}:{port}',remote=f'{IP}:{target}')])
            f=d/'client.json';f.write_text(json.dumps(profile))
            with (d/'client-log').open('wb') as log:
                proc=export_loopback.start([binary,'client','--disable-update-check','-c',str(f)],stdout=log,stderr=log,cwd=d)
                try:
                    for _ in range(160):
                        line=(d/'client-log').read_text(errors='ignore')
                        if 'forwarding' in line.lower() or proc.poll() is not None:break
                        time.sleep(.1)
                    if proc.poll() is not None:
                        assert not allow and 'auth' in line.lower()
                        return
                    assert 'UDP forwarding listening' in line
                    time.sleep(.2)
                    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as test:
                        b=os.urandom(size);test.settimeout(2)
                        test.sendto(b,(IP,port))
                        try:r=test.recv(2048)
                        except socket.timeout:assert not allow,'no UDP response'
                        else:assert allow and r==b+b'REPLY'
                finally:
                    proc.terminate();proc.wait(timeout=5)
        runner=hysteria_agent.HysteriaRunner(binary,cert,key,d/'runtime',listen=IP)
        stack.callback(runner.stop)
        runner.apply(cfg,check_only=True)
        a,b=link(0),link(1)
        runner.apply(cfg)
        with patch.object(runner,'secret','incorrect'):
            try:runner.stats()
            except RuntimeError:pass
            else:raise AssertionError('open stats')
        probe(a,20,False)
        assert list(runner.stats().values())==[{'tx':20,'rx':0}]
        runner.stop()
        print('PASS production ACL rejects loopback')
        stack.enter_context(patch.object(hysteria_agent,'policy',return_value=['direct(127.0.0.1/32)','reject(all)']))
        if devices:
            return devices(s,ids,client,runner,probe,link(0),'hy2',srv.origin,d,cert,key,[binary,sing,meta],origin.server_port)
        runner.apply(cfg)
        probe(a,79);probe(b,137)
        with patch.object(client,'report',side_effect=OSError('offline')):
            try:runner.flush(client,cfg['revision'],'')
            except OSError:pass
            else:raise AssertionError('expected dropped report')
        recovered=hysteria_agent.HysteriaRunner(binary,cert,key,d/'runtime',listen=IP)
        recovered.flush(client,cfg['revision'],'')
        def usage():
            return {v['name']:(v['up'],v['down']) for v in s.report()['customers']}
        print(usage())
        assert usage()=={'A':(99,84),'B':(137,142)}
        runner.flush(client,cfg['revision'],'')
        assert usage()=={'A':(99,84),'B':(137,142)}
        print('PASS two users, independent cumulative counters and duplicate')
        def refresh():
            p=client.config();runner.apply(p);return p
        with s.db() as db:db.execute('UPDATE customers SET quota=183 WHERE id=?',(ids[0],))
        refresh();probe(a,32,False);probe(b,33)
        with s.db() as db:db.execute('UPDATE customers SET quota=0')
        refresh();probe(a,34)
        s.action('customers',ids[0],'toggle',{});refresh();probe(a,35,False)
        s.action('customers',ids[0],'toggle',{});s.action('customers',ids[0],'rotate',{})
        refresh();probe(a,36,False);probe(link(0),37)
        runner.stop();cfg=refresh();probe(link(0),38)
        runner.flush(client,cfg['revision'],'')
        assert usage()=={'A':(208,208),'B':(170,180)},usage()
        print('PASS quota, reset, suspension, rotation, restart and cumulative totals')
        export_loopback.exercise(url(0),'hy2',False,d,cert,[binary,sing,meta],x.port(),origin.server_port,x.fetch_socks)
        print('PASS exports')
        with patch.object(runner,'stats',side_effect=OSError('unavailable')):
            try:runner.flush(client,cfg['revision'],'')
            except OSError:assert runner.fault
            else:raise AssertionError('silent loss of stats')
if __name__=='__main__':main()
