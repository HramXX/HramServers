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

def main(devices=None):
    wire='anytls' if '--anytls' in sys.argv else 'tuic'
    if wire=='anytls':sys.argv.remove('--anytls')
    binary,openssl,sing,meta=[str(Path(p).resolve(strict=True)) for p in sys.argv[1:]]
    pins=['a7d5d91c9ebdb3e20415cb3baadb76d5c3a64ec44674c48bc843ac4d4fa7edf8',
          'a6cef9c2aea0d2bfa6497e21b84ef2405cef0304183e668a5f598309e8b55978',
          'b52a72e207ada0074425e75e7bdf8c0cfdf30d5db507a6d9bc52acd7efa1a74b']
    if os.name=='nt':assert [hashlib.sha256(Path(b).read_bytes()).hexdigest() for b in [binary,sing,meta]]==pins
    node_setup.check_binary(Path(sing),pins[1] if os.name=='nt' else node_setup.SING['binary'],'1.14.13','sing-box')
    node_setup.check_binary(Path(binary),pins[0] if os.name=='nt' else node_setup.HY2['binary'],'2.14.2','hysteria')
    with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
        d=Path(tmp);cert=d/'cert.pem';key=d/'key.pem'
        subprocess.run([openssl,'req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,DNS:localhost.localdomain','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
        s=server.Store(d/'test.db')
        n=s.change('nodes',None,dict(name='UDP',host='localhost.localdomain',region='QA',enabled=True,port=x.port() if wire=='anytls' else hy.udpport(),wire=wire))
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
                                   version='1.14.13',sha256=hashlib.sha256(Path(sing).read_bytes()).hexdigest(),meter=binary)
        if os.name=='nt':
            stack.enter_context(patch.dict(node_setup.HY2,size=Path(binary).stat().st_size,binary=pins[0]))
        node_setup.stage(stage,args,n['token'],cfg,Path(sing).read_bytes(),key.read_bytes())
        if os.name=='nt':(stage/'sing-box').rename(stage/'sing-box.exe')
        if os.name=='nt':(stage/'hysteria').rename(stage/'hysteria.exe')
        class Ready(BaseException):pass
        with s.db() as db:db.execute('UPDATE nodes SET enabled=0')
        with patch.object(node_setup,'ROOT',stage),patch.object(node_setup,'DATA',d/'state'),patch.dict(os.environ,CREDENTIALS_DIRECTORY=str(stage/'private')),patch.object(sys,'argv',[]),patch.object(node_agent,'notify_ready',side_effect=Ready):
            try:node_setup.serve()
            except Ready:pass
            else:raise AssertionError('No ready notification')
        state=s.report()['nodes'][0]
        assert state['binary']=='1.14.13' and state['runtime']=='disabled'
        with s.db() as db:db.execute('UPDATE nodes SET enabled=1')
        assert client.config()==cfg
        print('PASS service entry, binary version, certificate, HTTPS and idle report')
        sock=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM));sock.bind((IP,0))
        threading.Thread(target=hy.echo,args=(sock,),daemon=True).start()
        target=sock.getsockname()[1]
        stack.enter_context(patch.object(hysteria_agent,'policy',return_value=['direct(127.0.0.1/32)','reject(all)']))
        runner=TuicRunner(sing,cert,key,d/'state',listen=IP,meter=binary,ca=cert)
        stack.callback(runner.stop)
        def url(i):
            with s.db() as db:secret=db.execute('SELECT secret FROM customers WHERE id=?',(ids[i],)).fetchone()[0]
            return srv.origin+'/s/'+secret
        def link(i):
            with urllib.request.urlopen(url(i),timeout=5) as r:return urllib.parse.urlsplit(base64.b64decode(r.read()).decode())
        runner.apply(cfg,check_only=True)
        runner.apply(cfg)
        def probe(u,length,allow=True):
            port=x.port()
            assert u.scheme==wire and u.port==cfg['port'] and u.hostname=='localhost.localdomain'
            q=dict(urllib.parse.parse_qsl(u.query))
            tls=dict(enabled=True,server_name=q['sni'],certificate_path=str(cert))
            out=dict(type=wire,server=IP,server_port=u.port,tls=tls)
            if wire=='anytls':
                assert u.password is None and q=={'sni':u.hostname}
                out.update(password=u.username)
            else:
                tls.update(alpn=[q['alpn']])
                out.update(uuid=u.username,password=u.password,udp_relay_mode=q['udp_relay_mode'],congestion_control=q['congestion_control'])
            profile=dict(inbounds=[dict(type='socks',listen=IP,listen_port=port)],outbounds=[out])
            path=d/'client.json';path.write_text(json.dumps(profile))
            with (d/'client.log').open('wb') as log:
                proc=export_loopback.start([sing,'run','-c',str(path)],stdout=log,stderr=log,cwd=d)
                try:
                    time.sleep(1)
                    datagram(port,target,length,allow)
                finally:proc.terminate();proc.wait(timeout=5)
        if devices:
            return devices(s,ids,client,runner,probe,link(0),wire,srv.origin,d,cert,key,[binary,sing,meta],origin.server_port)
        a,b=link(0),link(1)
        probe(a,79);probe(b,137)
        with patch.object(client,'report',side_effect=OSError('offline')):
            try:runner.flush(client,cfg['revision'],'')
            except OSError:pass
            else:raise AssertionError('expected dropped report')
        recovered=hysteria_agent.HysteriaRunner(binary,cert,key,d/'state',listen=IP)
        recovered.flush(client,cfg['revision'],'')
        def usage():
            return {v['name']:(v['up'],v['down']) for v in s.report()['customers']}
        print(usage())
        assert usage()=={'A':(79,84),'B':(137,142)}
        runner.flush(client,cfg['revision'],'')
        assert usage()=={'A':(79,84),'B':(137,142)}
        print('PASS two users, independent cumulative counters and duplicate')
        def refresh():
            p=client.config();runner.apply(p);return p
        with s.db() as db:db.execute('UPDATE customers SET quota=163 WHERE id=?',(ids[0],))
        refresh();probe(a,32,False);probe(b,33)
        with s.db() as db:db.execute('UPDATE customers SET quota=0')
        refresh();probe(a,34)
        s.action('customers',ids[0],'toggle',{});refresh();probe(a,35,False)
        s.action('customers',ids[0],'toggle',{});s.action('customers',ids[0],'rotate',{})
        refresh();probe(a,36,False);probe(link(0),37)
        runner.stop();cfg=refresh();probe(link(0),38)
        runner.flush(client,cfg['revision'],'')
        assert usage()=={'A':(188,208),'B':(170,180)},usage()
        print('PASS quota, reset, suspension, rotation, restart and cumulative totals')
        received=[]
        def check_export(port,http):
            received.append(len(x.fetch_socks(port,http)))
            if wire=='anytls':datagram(port,target,61)
        export_loopback.exercise(url(0),wire,False,d,cert,[binary,sing,meta],x.port(),origin.server_port,check_export)
        time.sleep(.5)
        runner.flush(client,cfg['revision'],'')
        print('PASS exports',usage())
        request_size=len(b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
        extra=61 if wire=='anytls' else 0
        assert len(received)==2
        assert usage()=={'A':(188+2*(request_size+extra),208+sum(received)+(132 if extra else 0)),'B':(170,180)},usage()
        with patch.object(runner,'secret','incorrect'):
            runner.front.wait(timeout=6)
            assert runner.failed
        print('PASS stats authentication failure closed',wire)
        runner.stop();cfg=refresh()
        probe(link(1),45)
        runner.proc.kill();runner.proc.wait(timeout=5)
        runner.front.wait(timeout=6)
        assert runner.failed
        print('PASS meter loss stopped ingress')
if __name__=='__main__':main()
