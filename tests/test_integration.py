import secrets
import sys, tempfile, unittest, threading, json, urllib.request, urllib.error, http.cookiejar, base64, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import server,node_agent
class Integration(unittest.TestCase):
    def setUp(self):
        self.pw=secrets.token_urlsafe(32);self.viewer=secrets.token_urlsafe(32);self.temp=tempfile.TemporaryDirectory();self.store=server.Store(Path(self.temp.name)/'test.sqlite3');self.store.init('test',self.pw)
        self.http=server.serve(self.store,0);self.thread=threading.Thread(target=self.http.serve_forever,daemon=True);self.thread.start()
        self.base='http://127.0.0.1:'+str(self.http.server_port);self.jar=http.cookiejar.CookieJar();self.client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
    def tearDown(self):
        self.http.shutdown();self.http.server_close();self.thread.join();self.temp.cleanup()
    def req(self,path,body=None,expect=200,headers=None,raw=False):
        h=dict(headers or {})
        if body is not None:h.update({'Content-Type':'application/json','X-Hram-Request':'1'})
        q=urllib.request.Request(self.base+path,data=json.dumps(body).encode() if body is not None else None,headers=h)
        try:
            with self.client.open(q,timeout=10) as r:
                self.assertEqual(r.status,expect);return r.read() if raw else json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                self.assertEqual(e.code,expect)
                return json.loads(e.read()) if not raw else e.read()
    def test_ssh_panel(self):
        host='127.0.0.1:14183'
        self.req('/api/login',dict(login='test',password=self.pw),headers={'Host':host,'Origin':'http://'+host})
        self.assertFalse(self.req('/api/state')['panel_origin'])
        for headers in ({'Host':'panel.example'},{'X-Forwarded-Proto':'https'}):
            self.req('/api/state',expect=403,headers=headers)
        self.assertEqual(self.req('/join-ready',headers={'Host':'panel.example'})['origin'],'')

    def test_bot(self):
        import bot
        out=[]
        def local(method,data):
            if method=='sendMessage':out.append(data);return
            return [dict(update_id=i,message={'from':{'id':i},'chat':dict(id=i,type='private'),'text':'/status'}) for i in [1,2]]
        self.assertEqual(bot.poll(self.store,2,local,0),3)
        self.assertEqual([x['chat_id'] for x in out],[2])
    def test_grid(self):
        import manage
        self.login()
        a=self.req('/api/customers',dict(name='Demo',expires=server.now()+1000,enabled=True,team='Blue',quota=42))['id']
        n=self.req('/api/nodes',dict(name='Demo',region='QA',host='demo.example',port=443,enabled=True,scope='Red'))
        self.assertFalse(self.store.node_sync(n['id'],n['token'])['users'])
        self.req('/api/batch',dict(ids=[a,'missing'],op='team',team='Red'),400)
        self.assertEqual(self.store.report()['customers'][0]['team'],'Blue')
        self.req('/api/batch',dict(ids=[a],op='team',team='Red'))
        self.assertTrue(self.store.node_sync(n['id'],n['token'])['users'])
        self.req('/api/customers',dict(name='Guest',enabled=True,expires=server.now()+1000,sponsor=a))
        self.assertEqual(next(x for x in self.store.report()['customers'] if x['id']==a)['invites'],1)
        bill=self.req('/api/invoices',dict(customer=a,amount=123))
        import checkout
        fixture_session='cs_test_'+secrets.token_hex(12)
        def sandbox(method,path,fields,key):
            return dict(id=fixture_session,livemode=False,client_reference_id=bill['id'],amount_total=123,currency='rub',payment_status='paid',url='https://example.invalid')
        with self.assertRaises(ValueError):checkout.checkout(self.store,bill['id'],'invalid',api=sandbox)
        sid,_=checkout.checkout(self.store,bill['id'],'sk_test_'+secrets.token_hex(10),api=sandbox)
        checkout.checkout(self.store,bill['id'],'sk_test_'+secrets.token_hex(10),sid,api=sandbox)
        self.req('/api/invoices',dict(id=bill['id'],state='test_paid'),400)
        self.assertFalse(self.store.report()['ledger'])
        manage.viewer(self.store.path,'audit',self.viewer)
        self.req('/api/login',dict(login='audit',password=self.viewer))
        self.assertTrue(self.req('/api/state')['viewer'])
        self.req('/api/batch',dict(ids=[a],op='pause'),403)
        self.req('/api/customers/'+a+'/subscription',expect=403)
        manage.viewer(self.store.path,'audit')
        self.req('/api/state',expect=401)
        backup=self.store.path.with_suffix('.bak')
        manage.snapshot(self.store.path,backup)
        restored=backup.with_suffix('.restored')
        manage.snapshot(backup,restored)
        self.assertEqual(next(x for x in server.Store(restored).report()['customers'] if x['id']==a)['quota'],42)
    def login(self):self.req('/api/login',{'login':'test','password':self.pw})
    def plan(self):return self.req('/api/plans',{'name':'Plus','days':30,'price':29900,'description':'Test'})['id']
    def customer(self,p):return self.req('/api/customers',{'name':'Alice <script>','email':'','plan':p,'expires':server.now()+4000,'enabled':True,'note':'test'})['id']
    def node(self):return self.req('/api/nodes',{'name':'North','region':'Test','host':'test.example.invalid','port':8443,'enabled':True})
    def test_device_extra_migration(self):
        self.login()
        path='/api/customers/'+self.customer(self.plan())+'/devices'
        self.req(path,dict(op='enable',limit=2,confirm=True))
        a,b=[self.req(path,dict(op='issue',name=k)) for k in ('A','B')]
        self.req(path,dict(op='revoke',id=b['id']))
        def legacy(c):
            return [list(map(tuple,c.execute('SELECT * FROM '+t+' ORDER BY 1'))) for t in ('devices','device_protocols','device_modes')]
        with self.store.db() as c:
            before=legacy(c)
            c.execute('DROP TABLE device_extra')
        for i in range(2):
            self.http.store=server.Store(self.store.path)
            with self.store.db() as c:
                self.assertEqual(legacy(c),before)
                rows=list(map(tuple,c.execute('SELECT * FROM device_extra')))
                self.assertEqual([r[0] for r in rows],[a['id']])
                self.assertEqual(len(set(rows[0])),5)
                if i:self.assertEqual(rows,issued)
                issued=rows
            self.assertEqual(self.req(path)['devices'],[a])

    def test_devices(self):
        from concurrent.futures import ThreadPoolExecutor
        from unittest.mock import patch
        self.login();n=self.node();stamp=server.now()
        u=self.req('/api/customers',dict(name='D',enabled=True,expires=stamp+50000,quota=100))['id']
        v=self.customer(self.plan())
        url='/api/customers/'+u;path=url+'/devices';agent='/api/node/'+n['id']
        shared=self.req(url+'/subscription')['url'].split('/')[-1]
        h={'Authorization':'Bearer '+n['token']}
        def users():return self.req(agent+'/config',headers=h)['users']
        old=next(x['id'] for x in users() if x['customer']==u)
        def read(d,expected=200):return self.req(d['subscription'],raw=True,expect=expected)
        self.req(path,dict(op='enable',limit=2),400)
        self.req(path,dict(op='enable',limit=2,confirm=True))
        self.req('/s/'+shared,raw=True,expect=404)
        self.req(url+'/subscription',expect=409)
        a=self.req(path,dict(op='issue',name='A'))
        def issue(i):
            req=urllib.request.Request(self.base+path,data=json.dumps(dict(op='issue',name='B'+str(i))).encode(),headers={'X-Hram-Request':'1','Content-Type':'application/json'})
            try:
                with self.client.open(req) as res:return res.status,json.loads(res.read())
            except urllib.error.HTTPError as e:e.close();return e.code,None
        with ThreadPoolExecutor(2) as pool:results=sorted(pool.map(issue,range(2)),key=lambda x:x[0])
        self.assertEqual([r[0] for r in results],[200,409])
        b=results[0][1]
        self.req('/api/customers/'+v+'/devices',dict(op='rotate',id=a['id']),409)
        self.assertNotIn(a['subscription'],str(self.req('/api/state')))
        k=self.req('/api/access',dict(op='issue',label='test',days=1,scopes=['customers.read','customers.write','stats.read']))['token']
        for body in [None,dict(op='self_service',allowed=True),dict(op='revoke',id=a['id'])]:self.req(path,body,403,headers={'Authorization':'Bearer '+k})
        ro=self.req('/api/access',dict(op='issue',label='view',days=1,scopes=['customers.read','customers.secret','stats.read']))['token']
        view={'Authorization':'Bearer '+ro}
        self.assertEqual(self.req(path,headers=view)['limit'],2)
        self.req(path,dict(op='revoke',id=a['id']),403,headers=view)
        self.req(path,dict(op='self_service',allowed=True),403,headers=view)
        self.req(path,dict(op='self_service',allowed=1),400)
        self.assertFalse(self.req(path)['self_service'])
        self.req(path,dict(op='limit',limit=1),409)
        self.req(path,dict(op='limit',limit=33),400)
        self.req(path,dict(op='limit',limit=2))
        self.req(path,dict(op='disable'),400)
        ids={x['customer']:x['id'] for x in users()}
        self.assertEqual(set(ids),{v,a['id'],b['id']})
        self.assertNotIn(old,ids.values())
        for d in (a,b):
            self.assertIn(ids[d['id']],base64.b64decode(read(d)).decode())
            for fmt in ('xray','sing-box','mihomo'):
                data=self.req(d['subscription']+'/'+fmt,raw=True)
                self.assertIn(ids[d['id']].encode(),data)
                self.assertNotIn(ids[(a if d==b else b)['id']].encode(),data)
        profiles={}
        for wire in ('vmess','hy2','anytls','tuic','ss2022','pq'):
            extra=self.req('/api/nodes',dict(name=wire,region='test',host=wire+'.example.invalid',port=443,enabled=True,wire=wire,transport='aead' if wire=='ss2022' else 'tls'))
            cfg=self.store.node_sync(extra['id'],extra['token'])
            self.assertEqual(len(cfg['users']),3)
            profiles[wire]=extra
            if wire=='pq':
                self.store.node_sync(extra['id'],extra['token'],dict(runtime='running',binary='26.12.31',pq=secrets.token_urlsafe(1184)))
        trojan=self.req('/api/nodes',dict(name='T',region='qa',host='t.example.invalid',port=443,enabled=True,wire='trojan',transport='reality',sni='qa.example.invalid',pub=secrets.token_urlsafe(32),sid='0123456789abcdef'))
        profiles['trojan']=trojan
        def keys():
            return {wire:{x['customer']:x['id'] for x in self.store.node_sync(p['id'],p['token'])['users']} for wire,p in profiles.items()}
        before=keys()
        def passwords():
            p=profiles['tuic']
            return {x['customer']:x['password'] for x in self.store.node_sync(p['id'],p['token'])['users']}
        initial=passwords()
        self.assertEqual(len(set(initial.values())),3)
        for d,other in ((a,b),(b,a)):
            self.assertEqual(len({ids[d['id']],*[k[d['id']] for k in before.values()]}),8)
            self.assertEqual(len(base64.b64decode(read(d)).decode().splitlines()),8)
            for wire,p in profiles.items():
                values=before[wire]
                for fmt in ('xray','sing-box','mihomo'):
                    if (wire=='pq' and fmt!='xray') or (wire in ('anytls','tuic','hy2') and fmt=='xray'):
                        self.req(d['subscription']+'/'+fmt+'/'+p['id'],expect=404,raw=True)
                        continue
                    raw=self.req(d['subscription']+'/'+fmt+'/'+p['id'],raw=True)
                    self.assertIn(values[d['id']].encode(),raw)
                    if wire=='tuic':
                        self.assertIn(initial[d['id']].encode(),raw)
                        for foreign in (v,other['id']):self.assertNotIn(initial[foreign].encode(),raw)
                    for foreign in (v,other['id']):self.assertNotIn(values[foreign].encode(),raw)
        run=server.uid()
        def report(x,y):
            samples=[dict(customer=d['id'],run=run,up=z,down=0) for d,z in ((a,x),(b,y))]
            self.req(agent+'/report',dict(traffic=samples),headers=h)
        def usage():return next(c for c in self.req('/api/customers') if c['id']==u)
        with patch.object(server,'now',return_value=stamp) as clock:
            self.req(url+'/cycle',dict(op='set',days=1,anchor=stamp-86399))
            report(50,50);report(50,50)
            self.assertEqual(usage()['used'],100)
            self.assertEqual(len(users()),1);read(a,404)
            clock.return_value+=1
            self.assertEqual(len(users()),3)
            new=self.req(path,dict(op='rotate',id=a['id']))
            read(a,404);read(new);read(b)
            self.assertNotEqual(passwords()[a['id']],initial[a['id']])
            self.assertEqual(passwords()[b['id']],initial[b['id']])
            for wire,values in keys().items():
                self.assertNotEqual(values[a['id']],before[wire][a['id']])
                for keep in (v,b['id']):self.assertEqual(values[keep],before[wire][keep])
            self.assertNotIn(ids[a['id']],[x['id'] for x in users()])
            self.req(path,dict(op='revoke',id=new['id']))
            self.http.store=server.Store(self.store.path)
            read(new,404);read(b)
            report(60,70);report(60,70)
            self.assertEqual((usage()['used'],usage()['lifetime']),(30,130))
            self.assertEqual(self.req('/api/history?period=24h&customer='+u)['up'],130)
            for wire,p in profiles.items():
                self.assertNotIn(a['id'],keys()[wire])
                for _ in range(2):
                    self.store.node_sync(p['id'],p['token'],dict(traffic=[dict(customer=d['id'],run=run,up=8,down=1) for d in (a,b)]))
            self.assertEqual((usage()['used'],usage()['lifetime']),(156,256))
            self.assertEqual(self.req('/api/history?period=24h&customer='+u)['down'],14)
            self.assertEqual(len(users()),1)
            self.req(path,dict(op='issue',name='C'))
            self.req(url+'/cycle',dict(op='reset'))
            self.req(url+'/rotate',{})
            read(b,404)
            rotated=self.req(path)['devices'][0]
            read(rotated)
            self.req(path,dict(op='disable',confirm=True))
            read(rotated,404)
            read(b,404);self.req('/s/'+shared,raw=True,expect=404)
            self.assertNotIn(old,[x['id'] for x in users()])
            with self.store.db() as db:self.assertEqual(db.execute('SELECT (SELECT COUNT(*) FROM device_protocols)+COUNT(*) FROM device_extra').fetchone()[0],0)
            for wire,values in keys().items():
                self.assertEqual(set(values),{u,v})
                self.assertNotIn(values[u],before[wire].values())

    def test_cycle(self):
        from unittest.mock import patch
        from concurrent.futures import ThreadPoolExecutor
        self.login();n=self.node();run=server.uid()
        start=server.now()
        cid=self.req('/api/customers',dict(name='Cycle',quota=100,expires=start+500000,enabled=True))['id']
        base='/api/customers/'+cid
        path=base+'/cycle'
        agent='/api/node/'+n['id']
        def sync(up,down=0,status=200):
            return self.req(agent+'/report',dict(traffic=[dict(run=run,customer=cid,up=up,down=down)]),status,headers={'Authorization':'Bearer '+n['token']})
        def state():return self.req('/api/customers')[0]
        def check(active,used):
            x=state()
            self.assertEqual(x['status'],'active' if active else 'limited')
            self.assertEqual(x['used'],used)
            self.assertEqual(bool(self.req(agent+'/config',headers={'Authorization':'Bearer '+n['token']})['users']),active)
            secret=self.req(base+'/subscription')['url'].split('/')[-1]
            data=self.req('/api/subscription/'+secret,expect=200 if active else 404)
            self.req('/s/'+secret,expect=200 if active else 404,raw=True)
            if active:self.assertEqual(data['used'],used)
        with patch.object(server,'now',return_value=start) as clock:
            sync(100);check(False,100)
            self.req(path,dict(op='set',days=1,anchor=start-86390))
            check(True,0)
            sync(190,9);check(True,99)
            clock.return_value+=9;sync(191,9);check(False,100)
            clock.return_value+=1;check(True,0)
            self.http.store=server.Store(self.store.path)
            self.req(agent+'/report',dict(traffic=[dict(run=run,customer=cid,up=i,down=9) for i in [500,-1]]),400,headers={'Authorization':'Bearer '+n['token']})
            check(True,0)
            sync(191,9);sync(50,5)
            with ThreadPoolExecutor(4) as pool:list(pool.map(lambda i:sync(200+i,20-i),range(4)))
            check(True,23)
            old=n['token'];new=self.req('/api/nodes/'+n['id']+'/rotate',{})
            sync(999,status=401);n.update(new)
            self.req(base+'/rotate',{});sync(203,20);check(True,23)
            self.req(path,dict(op='reset'));check(True,0)
            self.assertEqual(state()['cycle']['next'],start+86410)
            sync(204,20);check(True,1)
            clock.return_value+=2*86400
            sync(205,21);check(True,2)
            self.req(path,dict(op='lifetime'));check(False,226)
            self.assertEqual(self.req('/api/history?period=7d')['up'],205)

    def test_cycle_access(self):
        self.login();cid=self.customer(self.plan())
        path='/api/customers/'+cid+'/cycle'
        def key(*rights):
            k=self.req('/api/access',dict(op='issue',label='cycle',days=1,scopes=['customers.read',*rights]))
            return {'Authorization':'Bearer '+k['token']}
        body=dict(op='set',days=365,anchor=server.now())
        for h in (key('stats.read'),key('customers.write')):
            self.req(path,body,403,headers=h)
        for values in [dict(days=0),dict(days=366),dict(days=True),dict(anchor=server.now()+5000),dict(baseline=0)]:
            self.req(path,dict(body,**values),400)
        self.req(path,body,headers=key('stats.read','customers.write'))
        x=self.req('/api/customers',headers=key())[0]
        self.assertFalse({'cycle','used','up','down'} & x.keys())
        self.assertEqual(self.req('/api/customers',headers=key('stats.read'))[0]['cycle']['days'],365)

    def test_history(self):
        from unittest.mock import patch
        from concurrent.futures import ThreadPoolExecutor
        self.login();cid=self.customer(self.plan());n=self.node()
        path='/api/node/'+n['id']+'/report'
        run=server.uid()
        def sample(u,d,r=run):return dict(customer=cid,run=r,up=u,down=d)
        def send(*items,status=200):
            self.req(path,dict(traffic=list(items)),status,headers={'Authorization':'Bearer '+n['token']})
        def hist(period='24h'):return self.req('/api/history?period='+period)
        # Pre-upgrade watermark
        with self.store.db() as c:c.execute('INSERT INTO traffic VALUES(?,?,?,?,?)',(n['id'],run,cid,100,200))
        self.http.store=server.Store(self.store.path)
        self.assertEqual(hist()['rows'],[])
        day=server.now()//86400*86400
        with patch.object(server,'now',return_value=day-1) as clock:
            send(sample(111,210),sample(111,210))
            send(sample(119,205))
            send(sample(120,230),sample(-1,1),status=400)
            self.assertEqual(hist()['rows'],[dict(time=day-3600,up=19,down=10)])
            clock.return_value=day
            self.req('/api/customers/'+cid+'/rotate',{})
            new=self.req('/api/nodes/'+n['id']+'/rotate',{})
            send(sample(500,600),status=401);n.update(new)
            self.http.store=server.Store(self.store.path)
            with ThreadPoolExecutor(4) as pool:list(pool.map(lambda i:send(sample(120+i,220-i)),range(4)))
            send(sample(1,2,server.uid()))
            self.assertEqual(hist('7d')['rows'][-1],dict(time=day,up=5,down=12))
            self.assertEqual(hist('30d')['up'],24)
            self.assertEqual(self.req('/api/stats')['customers'][0]['down'],222)
            clock.return_value+=3600
            send(sample(0,0,server.uid()))
            self.assertEqual(hist()['rows'][-1],dict(time=day+3600,up=0,down=0))
            clock.return_value=day+89*86400
            self.assertEqual(len(hist('90d')['rows']),1)
            self.assertEqual(hist()['rows'],[])
            clock.return_value+=86400
            send()
            self.assertEqual(hist('90d')['rows'],[])
            with self.store.db() as c:self.assertEqual(c.execute('SELECT count(*) FROM hourly').fetchone()[0],0)

    def test_history_permissions(self):
        self.login();cid=self.customer(self.plan());n=self.node()
        self.store.node_sync(n['id'],n['token'],dict(traffic=[dict(customer=cid,run=server.uid(),up=3,down=9)]))
        def key(*scopes):
            k=self.req('/api/access',dict(op='issue',label='hist',days=1,scopes=list(scopes)))
            return {'Authorization':'Bearer '+k['token']}
        url='/api/history?period=24h'
        for suffix in ['&period=7d','&extra=1','&node=x','0']:self.req(url+suffix,expect=400)
        self.req(url,headers=key('customers.read'),expect=403)
        h=key('stats.read','customers.read')
        self.req(url+'&node='+n['id'],headers=h,expect=403)
        self.req('/api/export/history?period=24h',headers=h,expect=403)
        self.assertEqual(self.req(url+'&customer='+cid,headers=h)['down'],9)
        self.assertEqual(self.req(url+'&customer='+server.uid(),headers=h)['rows'],[])
        doc=self.req('/api/openapi.json',headers=h)['paths']
        self.assertNotIn('/api/export/history',doc)
        self.assertEqual([x['name'] for x in doc['/api/history']['get']['parameters']],['period','customer'])
        h=key('stats.read','nodes.read','export')
        self.req(url+'&customer='+cid,headers=h,expect=403)
        self.assertEqual(self.req('/api/export/history?period=24h&node='+n['id'],headers=h)['up'],3)

    def test_previous_agent(self):
        self.login()
        n=self.node()
        path='/api/node/'+n['id']+'/config'
        h={'Authorization':'Bearer '+n['token']}
        previous=self.req(path,headers=h)
        self.assertNotIn('wire',previous)
        data=dict(name='North',region='Test',host='test.example.invalid',port=8443,enabled=True)
        self.req('/api/nodes/'+n['id'],dict(data,wire='vision'))
        self.req(path,headers=h,expect=403)
        cfg=self.req(path,headers=dict(h,**{'X-Hram-Profiles':'1'}))
        self.assertEqual(node_agent.validate_remote(cfg)['wire'],'vision')
        self.req('/api/nodes/'+n['id'],dict(data,wire='tcp'))
        self.assertEqual(self.req(path,headers=h),previous)
    def test_auth_csrf_logout(self):
        self.req('/api/state',expect=401);self.req('/api/login',{'login':'test','password':'bad'},expect=401)
        self.req('/api/login',{'login':'test','password':self.pw},expect=403,headers={'Origin':'https://other.invalid'})
        self.login();self.assertEqual(len(self.jar),1);self.req('/api/state')
        self.req('/api/logout',{});self.req('/api/state',expect=401)
    def test_full_workflow(self):
        self.login();p=self.plan();c=self.customer(p);n=self.node()
        data=self.req('/api/state');self.assertEqual(len(data['customers']),1);self.assertNotIn('secret',data['customers'][0]);self.assertNotIn('token_hash',data['nodes'][0])
        self.assertEqual(data['nodes'][0]['status'],'offline')
        h={'Authorization':'Bearer '+n['token']}
        self.req('/api/node/'+n['id']+'/config',expect=401)
        config=self.req('/api/node/'+n['id']+'/config',headers=h);node_agent.validate_remote(config);self.assertEqual(len(config['users']),1)
        built=node_agent.render_config(config,'cert','key',server.now());self.assertEqual(built['inbounds'][0]['settings']['users'][0]['id'],config['users'][0]['id'])
        self.req('/api/node/'+n['id']+'/report',{'revision':config['revision'],'error':''},headers=h)
        self.assertEqual(self.req('/api/state')['nodes'][0]['status'],'online')
        url=self.req('/api/customers/'+c+'/subscription')['url'];sub=url.removeprefix(self.base)
        v=base64.b64decode(self.req(sub,raw=True)).decode();self.assertIn('vless://'+config['users'][0]['id']+'@test.example.invalid:8443',v)
        self.req('/api/customers/'+c+'/toggle',{});self.req(sub,expect=404,raw=True);self.assertEqual(self.req('/api/node/'+n['id']+'/config',headers=h)['users'],[])
        self.req('/api/customers/'+c+'/toggle',{});before=self.req('/api/state')['customers'][0]['expires']
        self.req('/api/customers/'+c+'/renew',{'days':5});self.assertEqual(self.req('/api/state')['customers'][0]['expires'],before+5*86400)
        self.req('/api/customers/'+c+'/rotate',{});self.req(sub,expect=404,raw=True)
        self.assertNotEqual(self.req('/api/node/'+n['id']+'/config',headers=h)['users'][0]['id'],config['users'][0]['id'])
        self.req('/api/plans/'+p+'/delete',{},expect=400);self.req('/api/ledger',{'customer':c,'amount':29900,'note':'paid'})
        self.req('/api/customers/'+c+'/delete',{});self.assertEqual(self.req('/api/state')['ledger'][0]['customer_name'],'Alice <script>')
        new=self.req('/api/nodes/'+n['id']+'/rotate',{});self.req('/api/node/'+n['id']+'/config',headers=h,expect=401)
        self.req('/api/node/'+n['id']+'/config',headers={'Authorization':'Bearer '+new['token']});self.req('/api/nodes/'+n['id']+'/toggle',{})
        self.assertFalse(self.req('/api/node/'+n['id']+'/config',headers={'Authorization':'Bearer '+new['token']})['enabled'])
        restarted=server.Store(self.store.path).report();self.assertEqual(len(restarted['ledger']),1);self.assertGreater(len(restarted['audit']),5)
    def test_validation(self):
        self.login();self.req('/api/plans',{'name':'x','days':0,'price':0,'description':''},expect=400)
        self.req('/api/nodes',{'name':'x','region':'x','host':'not valid','port':443,'enabled':True},expect=400)
        self.req('/api/settings',{'company':'test','public_url':'http://unsafe.test'},expect=400)
        self.req('/api/settings',{'company':'HramServers','public_url':'https://panel.example.invalid'})
        self.assertEqual(self.req('/api/state')['settings']['public_url'],'https://panel.example.invalid')
if __name__=='__main__':unittest.main(verbosity=2)
