import secrets
import os,sys,ssl,subprocess,tempfile,time,socket,threading,urllib.request,urllib.error,json,http.server,http.cookiejar,base64
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import server,node_agent
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def recv_exact(s,n):
    out=b''
    while len(out)<n:
        part=s.recv(n-len(out))
        if not part:raise OSError('socket closed')
        out+=part
    return out
def fetch_socks(socks,target):
    with socket.create_connection(('127.0.0.1',socks),timeout=4) as s:
        s.settimeout(12);s.sendall(b'\x05\x01\x00');assert recv_exact(s,2)==b'\x05\x00'
        s.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('127.0.0.1')+target.to_bytes(2,'big'))
        h=recv_exact(s,4)
        if h[1]!=0:raise OSError('SOCKS connection refused')
        if h[3]==1:recv_exact(s,6)
        elif h[3]==4:recv_exact(s,18)
        elif h[3]==3:recv_exact(s,recv_exact(s,1)[0]+2)
        s.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
        b=b''
        while True:
            x=s.recv(8192)
            if not x:break
            b+=x
            if b'HRAM_TUNNEL_OK' in b:break
        if b'HRAM_TUNNEL_OK' not in b:raise OSError('origin response missing')
        return b
class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.send_header('Content-Length','14');self.end_headers();self.wfile.write(b'HRAM_TUNNEL_OK')
    def log_message(self,*a):pass
def main(device_test=None):
    wire=sys.argv[sys.argv.index('--wire')+1] if '--wire' in sys.argv else 'tcp'
    binary=sys.argv[1];openssl=sys.argv[2]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);cert=d/'cert.pem';key=d/'key.pem'
        subprocess.run([openssl,'req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,DNS:localhost.localdomain,IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
        s=server.Store(d/'data.sqlite3');s.init('admin',secrets.token_urlsafe(24))
        origin=http.server.ThreadingHTTPServer(('127.0.0.1',0),Origin);threading.Thread(target=origin.serve_forever,daemon=True).start()
        vpnport,socksport=port(),port()
        # Test-only explicit firewall exception, restricted to the temporary local HTTP origin.
        original_render=node_agent.render_config
        def local_render(*args,**kwargs):
            cfg=original_render(*args,**kwargs)
            cfg['outbounds'][0]['settings']={'firewall':[{'action':'allow','network':'tcp','ip':['127.0.0.1/32'],'port':str(origin.server_port)},{'action':'block'}]}
            return cfg
        node_agent.render_config=local_render
        extra={}
        if wire=='trojan':
            assert '--reality' in sys.argv
            private,pub=[line.split(':',1)[1].strip() for line in subprocess.check_output([binary,'x25519'],text=True).splitlines()[:2]]
            extra=dict(transport='reality',sni='local.example',pub=pub,sid='1234567812345678')
        n=s.change('nodes',None,dict(name='QA',region='loopback',host='localhost.localdomain',port=vpnport,wire=wire,enabled=True,**extra))
        c=s.change('customers',None,dict(name='QA',email='',plan=None,expires=server.now()+1000,enabled=True,note=''))
        srv=server.serve(s,0)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.set_alpn_protocols(['h2','http/1.1']) if '--reality' in sys.argv else None;ctx.load_cert_chain(cert,key);srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
        srv.origin='https://localhost:'+str(srv.server_port)
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        os.environ['SSL_CERT_FILE']=str(cert)
        # Install a process-local HTTPS handler trusting only the test certificate.
        urllib.request.install_opener(urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert)))))
        agent=node_agent.Client(srv.origin,n['id'],n['token'],str(cert));p=agent.config();assert len(p['users'])==1
        prefix=wire+('-reality-' if '--reality' in sys.argv else '-tls-');log=open(d/(prefix+'xray-server.log'),'wb');clog=open(d/(prefix+'xray-client.log'),'wb');runner=node_agent.Runner(binary,cert,key,d/'runtime',listen='127.0.0.1',log=log);client=None
        try:
            if '--reality' in sys.argv:
                import profile_node
                private,pub=[line.split(':',1)[1].strip() for line in subprocess.check_output([binary,'x25519'],text=True).splitlines()[:2]]
                runner.reality=dict(sni='local.example',private=private,pub=pub,sid='1234567812345678',target='127.0.0.1:'+str(srv.server_port))
                profile_node.set_profile(s.path,n['id'],'local.example',pub,'1234567812345678')
                p=agent.config()
            if device_test and wire in ('trojan','vmess','pq','ss2022'):
                return device_test(s,c['id'],srv,agent,runner,d,cert,origin,socksport,prefix,wire)
            # Exercise service entry and a real empty-user Xray -test without public listeners.
            import node_setup,types,hashlib
            from unittest.mock import patch
            class Ready(BaseException):pass
            binary_data=Path(binary).read_bytes()
            binary_version=subprocess.check_output([binary,'version'],text=True).split()[1]
            local=None
            if runner.reality:
                local=dict(runner.reality,sni='127.0.0.1')
                profile_node.set_profile(s.path,n['id'],local['sni'],pub,local['sid'])
            s.action('customers',c['id'],'toggle',{})
            args=types.SimpleNamespace(panel=srv.origin,id=n['id'],version=binary_version,sha256=hashlib.sha256(binary_data).hexdigest(),ca=cert,cert=None if local else cert,tls_ca=None if local else cert,reality=bool(local))
            stage=d/'managed'
            if '--join' in sys.argv:
                import contextlib,node_join,release,test_join
                assert not local
                signing=d/'one-off'
                subprocess.run([openssl,'genpkey','-algorithm','ED25519','-out',str(signing)],check=True)
                pem=subprocess.check_output([openssl,'pkey','-in',str(signing),'-pubout'])
                asset=release.join_script(test_join.ROOT,signing,pem)
                with patch.object(server,'JOIN',asset):
                    result=test_join.ui_pipe(srv.origin,cert,n['id'],node_setup.digest(asset))
                    assert result.returncode==0 and b'Ed25519 OK' in result.stdout,result.stderr
                def activate(a,auth):
                    token,cfg=auth
                    node_setup.stage(stage,a,token,cfg,Path(a.binary).read_bytes(),node_setup.private(a.key))
                factory=tempfile.TemporaryDirectory
                with contextlib.ExitStack() as stack:
                    def fake(obj,name,**kw):stack.enter_context(patch.object(obj,name,**kw))
                    fake(node_setup,'BASE',new=d/'not-installed')
                    fake(node_join.platform,'system',return_value='Linux')
                    fake(node_join.platform,'machine',return_value='x86_64')
                    fake(node_join,'platform_pin',return_value=dict(version=binary_version,binary=args.sha256))
                    fake(node_join,'obtain',return_value=binary_data)
                    fake(node_join,'local_path',side_effect=[cert,key])
                    fake(node_join.tempfile,'TemporaryDirectory',side_effect=lambda **kw:factory(dir=d))
                    fake(node_setup,'read_token',return_value=n['token'])
                    fake(node_setup,'install',side_effect=activate)
                    node_join.enroll(args,node_setup.digest(pem))
                print('PASS UI pipe verification, real HTTPS preflight, enrollment and staging')
            else:
                node_setup.stage(stage,args,n['token'],agent.config(),binary_data,json.dumps(local).encode() if local else key.read_bytes())
            if os.name=='nt':(stage/'xray').rename(stage/'xray.exe')
            with patch.object(node_setup,'ROOT',stage),patch.object(node_setup,'DATA',d/'managed-data'),patch.dict(os.environ,CREDENTIALS_DIRECTORY=str(stage/'private')),patch.object(sys,'argv',[]),patch.object(node_agent,'notify_ready',side_effect=Ready):
                try:node_setup.serve()
                except Ready:pass
                else:raise AssertionError('No readiness signal')
            state=s.report()['nodes'][0]
            assert state['runtime']=='idle' and state['binary']==binary_version and state['synced'],state['runtime']
            print('PASS: managed service startup, binary verification, Xray -test, idle HTTPS report')
            s.action('customers',c['id'],'toggle',{})
            if runner.reality:profile_node.set_profile(s.path,n['id'],'local.example',pub,'1234567812345678')
            p=agent.config()
            runner.apply(p);agent.report(p['revision'],'');assert s.report()['nodes'][0]['status']=='online'
            assert runner.proc and runner.proc.poll() is None
            if '--exports' in sys.argv:
                import export_loopback
                with s.db() as db:secret=db.execute('SELECT secret FROM customers WHERE id=?',(c['id'],)).fetchone()[0]
                export_loopback.exercise(srv.origin+'/s/'+secret,wire,bool(runner.reality),d,cert,[str(Path(b).resolve()) for b in [binary,*sys.argv[-2:]]],socksport,origin.server_port,fetch_socks)
                return
            def connect(uri=None):
                from urllib.parse import urlsplit,parse_qsl
                if uri is None:
                    with s.db() as db:secret=db.execute('SELECT secret FROM customers WHERE id=?',(c['id'],)).fetchone()[0]
                    with urllib.request.urlopen(srv.origin+'/s/'+secret,timeout=6) as response:
                        uri=base64.b64decode(response.read()).decode().strip()
                        if wire=='vmess':
                            x=json.loads(base64.b64decode(uri[8:]))
                            assert x['tls']=='tls' and x['aid']=='0' and x['net']=='tcp'
                            uri=f"vmess://{x['id']}@{x['add']}:{x['port']}?security=tls&sni={x['sni']}&type=tcp"
                link=urlsplit(uri)
                q=dict(parse_qsl(link.query,strict_parsing=True))
                assert link.scheme==(wire if wire in ('trojan','vmess') else 'vless') and link.hostname=='localhost.localdomain' and link.port==vpnport
                network=q['type']
                assert network==('tcp' if wire in ('vision','vmess','trojan') else wire)
                stream=dict(network='raw' if network=='tcp' else network,security=q['security'])
                if q['security']=='reality':
                    stream['realitySettings']=dict(serverName=q['sni'],password=q['pbk'],shortId=q['sid'],fingerprint=q['fp'])
                else:
                    tls=dict(serverName=q['sni'],certificates=[{'usage':'verify','certificateFile':str(cert)}])
                    if 'fp' in q:tls['fingerprint']=q['fp']
                    if 'alpn' in q:tls['alpn']=q['alpn'].split(',')
                    stream['tlsSettings']=tls
                if network=='grpc':stream['grpcSettings']=dict(serviceName=q['serviceName'],multiMode=q['mode']=='multi')
                if network=='xhttp':stream['xhttpSettings']=dict(path=q['path'],mode=q['mode'])
                settings=dict(address='127.0.0.1',port=link.port)
                if wire=='trojan':settings.update(password=link.username)
                elif wire=='vmess':settings.update(id=link.username,security=x['scy'])
                else:settings.update(id=link.username,encryption=q['encryption'])
                if wire=='vision':
                    assert q['flow']=='xtls-rprx-vision'
                    settings['flow']=q['flow']
                clientcfg={'log':{'loglevel':'debug'},'inbounds':[{'port':socksport,'listen':'127.0.0.1','protocol':'socks','settings':{'auth':'noauth'}}],
                    'outbounds':[dict(protocol=link.scheme,settings=settings,streamSettings=stream)]}
                cp=d/'client.json';cp.write_text(json.dumps(clientcfg))
                r=subprocess.run([binary,'run','-test','-config',str(cp)],capture_output=True,timeout=20)
                if r.returncode:raise RuntimeError('client config rejected')
                proc=subprocess.Popen([binary,'run','-config',str(cp)],stdout=clog,stderr=clog)
                time.sleep(.9)
                return proc
            if device_test:
                return device_test(s,c['id'],srv,agent,runner,connect,socksport,origin.server_port,prefix)
            client=connect()
            fetch_socks(socksport,origin.server_port);print('PASS: authenticated tunnel',prefix);time.sleep(.4);runner.flush(agent,p['revision'],'');usage=s.report()['customers'][0];assert usage['up']>0 and usage['down']>0,usage;runner.flush(agent,p['revision'],'');repeat=s.report()['customers'][0];assert (repeat['up'],repeat['down'])==(usage['up'],usage['down']);print('PASS: real Xray traffic counters, repeated snapshot not double-counted',usage['up'],usage['down'])
            with s.db() as db:db.execute('UPDATE customers SET quota=? WHERE id=?',(sum([usage['up'],usage['down']]),c['id']))
            p=agent.config();assert not p['users'];runner.apply(p)
            try:fetch_socks(socksport,origin.server_port)
            except (OSError,TimeoutError):print('PASS: traffic quota enforced')
            else:raise AssertionError('quota')
            with s.db() as db:db.execute('UPDATE customers SET quota=0')
            runner.apply(agent.config())
            assert client.poll() is None
            before=client.pid
            for attempt in range(3):
                try:fetch_socks(socksport,origin.server_port);break
                except OSError:
                    if attempt==2:raise
                    time.sleep(1)
            assert client.pid==before and client.poll() is None
            print('PASS same client after quota reset, attempt',attempt+1)
            s.action('customers',c['id'],'toggle',{});p=agent.config();assert p['users']==[];runner.apply(p);agent.report(p['revision'],'')
            try:fetch_socks(socksport,origin.server_port)
            except (OSError,TimeoutError):print('PASS: revoked customer cannot access origin')
            else:raise AssertionError('Access remained after revocation')
            s.action('customers',c['id'],'toggle',{});runner.apply(agent.config());fetch_socks(socksport,origin.server_port);print('PASS: access restored after renewal activation')
            s.action('customers',c['id'],'rotate',{});runner.apply(agent.config())
            try:fetch_socks(socksport,origin.server_port)
            except (OSError,TimeoutError):print('PASS: old credential fails after rotation')
            else:raise AssertionError('Old credential was accepted')
            client.terminate();client.wait(timeout=10)
            runner.stop()
            s=server.Store(d/'data.sqlite3')
            runner.apply(agent.config())
            client=connect()
            fetch_socks(socksport,origin.server_port)
            print('PASS fresh subscription after rotation and Xray restart',prefix,binary_version)
        finally:
            runner.stop()
            if client:
                client.terminate();client.wait(timeout=10)
            srv.shutdown();srv.server_close();origin.shutdown();origin.server_close();log.close();clog.close()
if __name__=='__main__':main()





