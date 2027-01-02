"""Isolated two-key test. Reuse the TLS/REALITY harness and its local-only origin."""
from xray_loopback import main,fetch_socks
import urllib.request,time,base64

def exercise(s,cid,srv,agent,runner,connect,socks,target,prefix):
    def change(op,**kw):
        with s.db() as c:
            c.execute('BEGIN IMMEDIATE')
            return s.devices(c,cid,dict(op=op,**kw))
    def uri(path):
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
        assert up==2*len(b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n') and sum(x[1] for x in rows)==down,(up,down)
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
    print('PASS',prefix,'two meters',up,down,'quota, cycle, rotation, revoke, restart')

if __name__=='__main__':main(exercise)
