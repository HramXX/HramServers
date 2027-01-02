"""Loopback only. Select hy2, tuic or anytls before the four standard executable paths."""
import base64,sys,time,urllib.request,urllib.parse
from unittest.mock import patch
import hy2_loopback,tuic_loopback,export_loopback,xray_loopback as x
import server,hysteria_agent

def exercise(s,ids,client,runner,probe,old,wire,origin,d,cert,key,binaries,http):
    cid=ids[0]
    def change(op,**kw):
        with s.db() as c:
            c.execute('BEGIN IMMEDIATE')
            return s.devices(c,cid,dict(op=op,**kw))
    def refresh():
        p=client.config()
        runner.apply(p)
        return p
    def url(device):return origin+device['subscription']
    def link(device):
        with urllib.request.urlopen(url(device),timeout=5) as r:
            return urllib.parse.urlsplit(base64.b64decode(r.read()).decode())
    def check(up,down):
        usage={v['name']:(v['up'],v['down']) for v in s.report()['customers']}
        assert usage=={'A':(up+(20 if wire=='hy2' else 0),down),'B':(0,0)},usage
    change('enable',confirm=True,limit=2)
    a,b=[change('issue',name=name) for name in ('Phone','Laptop')]
    cfg=refresh()
    runner.flush(client,cfg['revision'],'')
    check(0,0)
    with s.db() as c:
        c.execute('BEGIN IMMEDIATE')
        s.cycle(c,cid,dict(op='set',days=1,anchor=server.now()))
        c.execute('UPDATE customers SET quota=442 WHERE id=?',(cid,))
    first,second=link(a),link(b)
    probe(old,40,False)
    probe(first,79);probe(second,137)
    with patch.object(client,'report',side_effect=OSError('offline')):
        try:runner.flush(client,cfg['revision'],'')
        except OSError:pass
        else:raise AssertionError('report unexpectedly accepted')
    recovered=hysteria_agent.HysteriaRunner(binaries[0],cert,key,d/('runtime' if wire=='hy2' else 'state'),listen='127.0.0.1')
    recovered.flush(client,cfg['revision'],'')
    runner.flush(client,cfg['revision'],'')
    check(216,226)
    with s.db() as c:
        for device,size in ((a,79),(b,137)):
            row=c.execute('SELECT sum(up),sum(down) FROM traffic WHERE customer=? AND run LIKE ?',(cid,'%:'+device['id'])).fetchone()
            assert tuple(row)==(size,size+5),tuple(row)
    assert len(refresh()['users'])==1
    probe(first,31,False);probe(second,32,False)
    print('PASS',wire,'79/84 + 137/142, offline replay, quota 442')
    with s.db() as c:
        c.execute('BEGIN IMMEDIATE')
        s.cycle(c,cid,dict(op='reset'))
        c.execute('UPDATE customers SET quota=0 WHERE id=?',(cid,))
    new=change('rotate',id=a['id'])
    refresh()
    assert link(b)==second
    probe(first,36,False);third=link(new);probe(third,37)
    change('revoke',id=new['id'])
    cfg=refresh()
    probe(third,35,False)
    assert link(b)==second
    probe(second,38)
    runner.stop();cfg=refresh()
    probe(second,39)
    runner.flush(client,cfg['revision'],'')
    check(330,355)
    received=[]
    def fetch(port,target):received.append(len(x.fetch_socks(port,target)))
    export_loopback.exercise(url(b),wire,False,d,cert,binaries,x.port(),http,fetch)
    time.sleep(.5)
    runner.flush(client,cfg['revision'],'')
    assert len(received)==2
    check(438,355+sum(received))
    print('PASS',wire,'rotation, revoke, delayed report, restart, two TCP exports',sum(received))
    if wire=='hy2':
        with patch.object(runner,'stats',side_effect=OSError('unavailable')):
            try:runner.flush(client,cfg['revision'],'')
            except OSError:assert runner.fault
            else:raise AssertionError('silent loss of stats')
    else:
        runner.proc.kill();runner.proc.wait(timeout=5)
        runner.front.wait(timeout=6)
        assert runner.failed
    check(438,355+sum(received))
    print('PASS',wire,'meter fault detected')

if __name__=='__main__':
    profile=sys.argv.pop(1)
    if profile not in ('hy2','tuic','anytls'):raise SystemExit('Expected hy2, tuic or anytls')
    if profile=='anytls':sys.argv.append('--anytls')
    (hy2_loopback if profile=='hy2' else tuic_loopback).main(exercise)
