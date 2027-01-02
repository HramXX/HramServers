"""Isolated two-key test. Reuse the TLS/REALITY harness and its local-only origin."""
from xray_loopback import main,fetch_socks
import urllib.request,time,base64,sys

def extended(s,cid,srv,agent,runner,d,cert,origin,socks,prefix,wire):
    import subprocess,json,socket,threading,contextlib
    if wire=='pq':
        import node_agent
        pair=node_agent.local_pq(runner.binary,runner.directory,agent.token)
        runner.pq=pair['seed'];agent.pq=pair['client']
        agent.version=subprocess.check_output([runner.binary,'version'],text=True).split()[1]
        agent.runtime='running'
    if wire=='ss2022':
        prefix='ss2022-aead'
        runner.cert=runner.key=None
    def load(path):
        with urllib.request.urlopen(srv.origin+path+'/xray',timeout=8) as response:
            cfg=json.load(response)
        cfg['inbounds'][0]['port']=socks
        v=cfg['outbounds'][0]
        v['settings']['address']='127.0.0.1'
        if wire in ('pq','vmess'):
            v['streamSettings']['tlsSettings']['certificates']=[dict(usage='verify',certificateFile=str(cert))]
        if wire=='pq':assert v['settings']['encryption']=='mlkem768x25519plus.native.1rtt.'+agent.pq
        return cfg
    def connect(cfg):
        path=d/'client.json'
        path.write_text(json.dumps(cfg))
        args=[runner.binary,'run','-config',str(path)]
        subprocess.run(args+['-test'],check=True,capture_output=True,timeout=20)
        proc=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        time.sleep(.85)
        return proc
    with contextlib.ExitStack() as stack:
        udp=None
        if wire=='ss2022':
            import ss_loopback,hy2_loopback,node_agent
            from unittest.mock import patch
            sock=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
            sock.bind(('127.0.0.1',0))
            udp=sock.getsockname()[1]
            threading.Thread(target=hy2_loopback.echo,args=(sock,),daemon=True).start()
            render=node_agent.render_config
            def local(*args):
                cfg=render(*args)
                cfg['outbounds'][0]['settings']['firewall'].insert(0,dict(action='allow',network='udp',ip=['127.0.0.1/32'],port=str(udp)))
                return cfg
            stack.enter_context(patch.object(node_agent,'render_config',local))
        p=agent.config();runner.apply(p);runner.flush(agent,p['revision'],'')
        exercise(s,cid,srv,agent,runner,connect,socks,origin.server_port,prefix,load,udp)

def exercise(s,cid,srv,agent,runner,connect,socks,target,prefix,load=None,udp=None):
    def change(op,**kw):
        with s.db() as c:
            c.execute('BEGIN IMMEDIATE')
            return s.devices(c,cid,dict(op=op,**kw))
    def uri(path):
        if load:return load(path)
        with urllib.request.urlopen(srv.origin+path,timeout=6) as res:
            return base64.b64decode(res.read()).decode().strip()
    def apply():
        cfg=agent.config()
        runner.apply(cfg)
        return cfg
    def probe(link,allowed):
        proc=connect(link)
        try:
            assert proc.poll() is None
            if udp:
                from ss_loopback import datagram
                datagram(socks,udp,30,allowed)
            try:body=fetch_socks(socks,target)
            except OSError:
                if allowed:raise
                return
            assert allowed,'Revoked key still accepted'
            return len(body)
        finally:
            proc.terminate();proc.wait(timeout=8)
    with s.db() as c:old=uri('/s/'+c.execute('SELECT secret FROM customers').fetchone()[0])
    change('enable',limit=2,confirm=True)
    a,b=[change('issue',name=x) for x in ('One','Two')]
    p=apply()
    assert len(p['users'])==2
    first,second=uri(a['subscription']),uri(b['subscription'])
    probe(old,False)
    down=probe(first,True)+probe(second,True)
    time.sleep(.5)
    runner.flush(agent,p['revision'],'')
    runner.flush(agent,p['revision'],'')
    with s.db() as c:
        rows=list(c.execute('SELECT up,down FROM traffic WHERE customer=?',(cid,)))
        assert len(rows)==2 and all(x[0]>0 and x[1]>0 for x in rows)
        up=sum(x[0] for x in rows)
        payload=60 if udp else 0
        assert up==payload+2*len(b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n') and sum(x[1] for x in rows)==down+(70 if udp else 0),(up,down)
        c.execute('UPDATE customers SET quota=? WHERE id=?',(up+down,cid))
    assert not apply()['users']
    probe(first,False)
    with s.db() as c:
        c.execute('BEGIN IMMEDIATE')
        s.cycle(c,cid,dict(op='set',anchor=int(time.time())-1,days=1))
    apply()
    probe(second,True)
    new=change('rotate',id=a['id'])
    apply()
    probe(first,False)
    replacement=uri(new['subscription'])
    probe(replacement,True)
    change('revoke',id=a['id'])
    assert len(apply()['users'])==1
    probe(replacement,False)
    runner.stop()
    cfg=apply()
    probe(second,True)
    runner.flush(agent,cfg['revision'],'')
    print('PASS',prefix,'two meters',up,down+(70 if udp else 0),'quota, cycle, rotation, revoke, restart')

if __name__=='__main__':
    wire=sys.argv[sys.argv.index('--wire')+1] if '--wire' in sys.argv else 'tcp'
    main(extended if wire in ('trojan','vmess','pq','ss2022') else exercise)
