import concurrent.futures,contextlib,copy,hashlib,http.cookiejar,json,secrets,sqlite3,sys,tempfile,threading,time,unittest,urllib.error,urllib.request
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import billing,lab_provider,server

def browser():return urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
class Billing(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        self.key=secrets.token_bytes(32);self.path=Path(d.name)/'test.db'
        self.s=server.Store(self.path,self.key)
        password=secrets.token_urlsafe(20);self.s.init('qa',password)
        self.p=self.s.change('plans',None,dict(name='Month',days=30,price=35000))['id']
        self.alt=self.s.change('plans',None,dict(name='Next',days=10,price=10000))['id']
        self.users=[self.s.change('customers',None,dict(name='Person'+str(i),enabled=True,expires=server.now()-60,quota=4000))['id'] for i in range(2)]
        self.start();self.a=browser()
        self.call('/api/login',dict(login='qa',password=password),self.a)
        self.control(op='configure',notifications=True,checkout=True)
        self.clients=[];self.codes=[]
        for user in self.users:
            code=self.control(op='issue',customer=user)['code'];self.codes.append(code)
            client=browser();self.clients.append(client)
            self.call('/api/cabinet/login',dict(code=code),client)
        self.b,self.other=self.clients
    def start(self):
        self.http=server.serve(self.s,0)
        self.base='http://127.0.0.1:'+str(self.http.server_port)
        self.thread=threading.Thread(target=self.http.serve_forever,daemon=True);self.thread.start()
    def tearDown(self):self.stop()
    def stop(self):self.http.shutdown();self.http.server_close();self.thread.join()
    def call(self,path,b=None,client=None,status=200,headers=None):
        raw=b if isinstance(b,bytes) else None if b is None else json.dumps(b).encode()
        req=urllib.request.Request(self.base+path,data=raw,headers={'X-Hram-Request':'1','Content-Type':'application/json',**(headers or {})})
        try:r=(client or browser()).open(req,timeout=15)
        except urllib.error.HTTPError as e:r=e
        with r:
            data=r.read()
            self.assertEqual(r.status,status,(path,r.status,status))
            return json.loads(data)
    def control(self,**kw):return self.call('/api/billing',kw,self.a)
    def promo(self,**changes):
        return self.control(**dict(dict(op='promo-create',kind='percent',value=15,days=7,total=1,personal=1,plan=''),**changes))
    def test_device_self_service(self):
        cid,other=self.users
        path='/api/customers/'+cid+'/devices'
        url='/api/cabinet/devices'
        self.s.change('nodes',None,dict(name='One',host='local.example.invalid',port=443,enabled=True,region='qa'))
        self.call(path,dict(op='enable',limit=1,confirm=True),self.a)
        code=self.control(op='issue',customer=cid)['code']
        self.call('/api/cabinet/login',dict(code=code),self.b)
        def info():return self.call('/api/cabinet',client=self.b)
        def change(body,status=200):return self.call(url,body,self.b,status)
        issue=dict(op='issue',name='Phone')
        grant=dict(op='self_service',allowed=True)
        self.assertFalse(info()['self_service'])
        self.call(url,issue,status=401)
        change(issue,403)
        self.call(path,grant,self.a)
        self.call(url,issue,self.b,403,{'X-Hram-Request':'0'})
        self.call(url,issue,self.other,403)
        self.call(url,issue,self.b,403,{'Origin':'https://different.invalid'})
        self.call(url,issue,self.b,403,{'Authorization':'Bearer invalid'})
        change(issue,403)
        self.hook(lab_provider.event(self.order()))
        for body in [grant,dict(op='limit',limit=32),dict(op='disable',confirm=True),dict(issue,customer=other),dict(issue,credit=1)]:
            change(body,400)
        gate=threading.Barrier(2)
        def race(admin):
            request=urllib.request.Request(self.base+(path if admin else url),data=json.dumps(issue).encode(),
                headers={'X-Hram-Request':'1','Content-Type':'application/json'})
            gate.wait(timeout=10)
            try:
                with (self.a if admin else self.b).open(request,timeout=15) as response:return response.status
            except urllib.error.HTTPError as error:
                error.close();return error.code
        with concurrent.futures.ThreadPoolExecutor(2) as pool:self.assertEqual(sorted(pool.map(race,[True,False])),[200,409])
        key,=info()['devices']
        self.assertEqual(info()['limit'],1)
        with self.s.db() as c:
            c.execute('BEGIN IMMEDIATE')
            self.s.devices(c,other,dict(op='enable',limit=1,confirm=True))
            foreign=self.s.devices(c,other,issue)
        change(dict(op='rename',id=foreign['id'],name='Wrong'),409)
        for op in ('revoke','rotate'):change(dict(op=op,id=foreign['id'],confirm=True),409)
        change(dict(op='rename',id=key['id'],name='Desk'))
        self.assertEqual(info()['devices'][0]['subscription'],key['subscription'])
        rotate=dict(op='rotate',id=key['id'])
        change(rotate,400)
        change(dict(rotate,confirm=True))
        self.assertNotIn(key['subscription'],str(info()))
        with self.assertRaises(urllib.error.HTTPError) as gone:self.b.open(self.base+key['subscription'])
        self.assertEqual(gone.exception.code,404)
        gone.exception.close()
        self.call(path,dict(grant,allowed=False),self.a)
        change(dict(rotate,confirm=True),403)
        self.call(path,grant,self.a)
        with self.s.db() as c:c.execute('UPDATE customers SET quota=1,enabled=0 WHERE id=?',(cid,))
        change(dict(rotate,confirm=True),403)
        change(dict(op='revoke',id=key['id'],confirm=True))
        self.assertEqual(info()['devices'],[])
        self.assertNotIn(key['subscription'],str(info()))
        with self.s.db() as c:
            audit=list(c.execute("SELECT action,description FROM audit WHERE actor=? AND action LIKE 'Устройства%' ",('customer/'+cid,)))
            self.assertTrue(any('revoke' in row[0] for row in audit))
            self.assertNotIn(key['subscription'][3:],str(list(map(tuple,audit))))
            self.assertEqual(c.execute('SELECT name FROM devices WHERE id=?',(foreign['id'],)).fetchone()[0],'Phone')
        self.control(op='revoke',customer=cid)
        change(issue,401)
        self.call(path,dict(op='disable',confirm=True),self.a)
        self.call(path,dict(op='enable',limit=2,confirm=True),self.a)
        self.assertFalse(self.call(path,client=self.a)['self_service'])

    def test_device_quota_and_session(self):
        cid=self.users[0]
        path='/api/customers/'+cid+'/devices'
        url='/api/cabinet/devices'
        n=self.s.change('nodes',None,dict(name='N',host='test.example.invalid',port=443,enabled=True,region='qa'))
        self.call(path,dict(op='enable',limit=2,confirm=True),self.a)
        self.call(path,dict(op='self_service',allowed=True),self.a)
        code=self.control(op='issue',customer=cid)['code']
        self.call('/api/cabinet/login',dict(code=code),self.b)
        self.hook(lab_provider.event(self.order()))
        issue=dict(op='issue',name='Phone')
        self.call(url,issue,self.b)
        key=self.call('/api/cabinet',client=self.b)['devices'][0]
        with self.s.db() as c:c.execute('UPDATE customers SET quota=10 WHERE id=?',(cid,))
        self.s.node_sync(n['id'],n['token'],dict(traffic=[dict(customer=key['id'],run=server.uid(),up=7,down=3)]))
        self.call(url,issue,self.b,403)
        self.call(url,dict(op='rotate',id=key['id'],confirm=True),self.b,403)
        self.call(url,dict(op='revoke',id=key['id'],confirm=1),self.b,400)
        self.call(url,dict(op='revoke',id=key['id'],confirm=True),self.b)
        self.assertEqual(self.call('/api/cabinet',client=self.b)['used'],10)
        self.call('/api/cabinet/logout',{},self.b)
        self.call(url,issue,self.b,401)

    def test_device_throttle(self):
        for _ in range(20):self.call('/api/cabinet/devices',dict(op='issue',name='x'),self.b,403)
        self.call('/api/cabinet/devices',dict(op='issue',name='x'),self.b,429)

    def test_device_cabinet(self):
        path='/api/customers/'+self.users[0]+'/devices'
        self.s.change('nodes',None,dict(name='One',host='local.example.invalid',port=443,enabled=True,region='qa'))
        self.call(path,dict(op='enable',limit=2,confirm=True),self.a)
        self.call('/api/cabinet',client=self.b,status=401)
        code=self.control(op='issue',customer=self.users[0])['code']
        self.call('/api/cabinet/login',dict(code=code),self.b)
        key=self.call(path,dict(op='issue',name='phone'),self.a)
        info=lambda b:self.call('/api/cabinet',client=b)
        self.assertNotIn('subscription',info(self.b)['devices'][0])
        self.hook(lab_provider.event(self.order()))
        x=info(self.b)
        self.assertNotIn('subscription',x)
        self.assertEqual(x['devices'],[key])
        self.assertNotIn('devices',info(self.other))
        self.call(path,dict(op='rotate',id=key['id']),self.a)
        self.assertNotIn(key['subscription'],str(info(self.b)))
        self.call(path,dict(op='revoke',id=key['id']),self.a)
        self.assertEqual(info(self.b)['devices'],[])

    def test_cycle_billing(self):
        n=self.s.change('nodes',None,dict(name='Test',host='test.example.invalid',port=443,region='Test',enabled=True))
        run=server.uid()
        def send(amount):
            self.s.node_sync(n['id'],n['token'],dict(traffic=[dict(customer=u,run=run,up=amount,down=0) for u in self.users]))
        def info(client):return self.call('/api/cabinet',client=client)
        send(4000)
        stamp=server.now()
        path='/api/customers/'+self.users[0]+'/cycle'
        self.call(path,dict(op='set',days=1,anchor=stamp-86000),self.a)
        self.assertFalse(info(self.b)['active'])
        send(4080)
        self.hook(lab_provider.event(self.order()))
        self.assertTrue(info(self.b)['active'])
        self.assertEqual(info(self.b)['used'],80)
        send(8000)
        self.hook(lab_provider.event(self.order(self.alt)))
        x=info(self.b)
        self.assertEqual((x['used'],x['lifetime'],x['active']),(4000,8000,False))
        self.assertNotIn('subscription',x)
        with patch.object(billing,'now',return_value=stamp+400):
            x=info(self.b)
            self.assertEqual(x['used'],0)
            self.assertIn('subscription',x)
        self.call(path,dict(op='reset'),self.a)
        self.assertEqual(info(self.other)['used'],8000)
        self.assertIsNone(info(self.other)['cycle'])

    def test_discount(self):
        p=self.promo(plan=self.p,total=2)
        quote='/api/cabinet/quote';orders='/api/cabinet/orders'
        b=dict(plan=self.p,promo=p['code'])
        self.call(quote,dict(b,plan=self.alt),self.b,409)
        q=self.call(quote,b,self.b)
        self.assertEqual((q['original'],q['discount'],q['amount']),(35000,5250,29750))
        b.update(quote=q['quote'])
        self.call(orders,dict(b,amount=1),self.b,400)
        self.call(orders,b,self.other,409)
        ident=self.call(orders,b,self.b)['id']
        new=self.control(op='promo-rotate',id=p['id'])
        self.call(quote,dict(plan=self.p,promo=p['code']),self.other,409)
        self.control(op='promo-stop',id=p['id'])
        self.call(quote,dict(plan=self.p,promo=new['code']),self.other,409)
        with self.s.db() as c:x=dict(c.execute('SELECT * FROM orders WHERE id=?',(ident,)).fetchone())
        self.assertEqual(x['amount'],29750)
        self.hook(lab_provider.event(dict(x,amount=35000)),409)
        self.stop();self.s=server.Store(self.path,self.key);self.start()
        e=lab_provider.event(x)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results=list(pool.map(self.hook,[e,e]))
        self.assertEqual(sum(bool(r.get('duplicate')) for r in results),1)
        self.control(op='promo-start',id=p['id'])
        self.call(quote,dict(plan=self.p,promo=new['code']),self.b,409)
        data=self.call('/api/cabinet',client=self.b)
        self.assertEqual(data['orders'][0]['discount'],5250)
        self.assertNotIn(p['code'],str(self.call('/api/state',client=self.a)))
        self.assertNotIn(new['code'],str(data))
    def test_last_slot(self):
        p=self.promo(kind='fixed',value=9999)
        b=dict(plan=self.alt,promo=p['code'])
        def quoted(client):
            q=self.call('/api/cabinet/quote',b,client)
            self.assertEqual(q['amount'],1)
            return dict(b,quote=q['quote'])
        path='/api/cabinet/orders'
        def submit(pair):
            client,body=pair
            req=urllib.request.Request(self.base+path,data=json.dumps(body).encode(),headers={'X-Hram-Request':'1','Content-Type':'application/json'})
            try:
                with client.open(req) as r:return r.status
            except urllib.error.HTTPError as e:e.close();return e.code
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            codes=list(pool.map(submit,[(c,quoted(c)) for c in self.clients]))
        self.assertEqual(sorted(codes),[200,409])
        win,lose=[self.clients[codes.index(k)] for k in (200,409)]
        x=self.call('/api/cabinet',client=win)['orders'][0]
        self.call('/api/cabinet/cancel',dict(id=x['id']),win)
        self.call(path,quoted(lose),lose)
        with patch.object(billing,'now',return_value=server.now()+3700):
            self.call(path,quoted(win),win)
        with patch.object(billing,'now',return_value=server.now()+8*86400):
            with self.s.db() as c:self.assertFalse(billing.available(c,p['id']))
    def test_promo_failure(self):
        p=self.promo(days=1)
        b=dict(plan=self.p,promo=p['code'])
        def submit(client):
            q=self.call('/api/cabinet/quote',b,client)
            r=self.call('/api/cabinet/orders',dict(b,quote=q['quote']),client)
            with self.s.db() as c:return dict(c.execute('SELECT * FROM orders WHERE id=?',(r['id'],)).fetchone())
        x=submit(self.b)
        self.assertEqual(self.hook(lab_provider.event(x,'checkout.session.async_payment_failed'))['state'],'failed')
        self.hook(lab_provider.event(x),409)
        y=submit(self.other)
        self.s.change('plans',self.p,dict(name='Month',days=30,price=35001))
        self.hook(lab_provider.event(y),409)
        with self.s.db() as c:
            self.assertEqual(c.execute('SELECT amount,state FROM orders WHERE id=?',(y['id'],)).fetchone()[:],(29750,'invalidated'))
            c.execute('UPDATE promotions SET expires=?',(server.now(),))
        self.call('/api/cabinet/quote',b,self.b,409)

    def test_promo_rules(self):
        bad=dict(op='promo-create',kind='percent',value=100,days=1,total=1,personal=1,plan='')
        self.call('/api/billing',bad,self.a,400)
        key=self.call('/api/access',dict(op='issue',label='qa',days=1,scopes=['finance.read','finance.write','plans.read']),self.a)['token']
        self.call('/api/billing',bad,status=403,headers={'Authorization':'Bearer '+key})
        p=self.promo(kind='fixed',value=10000)
        self.call('/api/cabinet/quote',dict(plan=self.alt,promo=p['code']),self.b,409)
        self.assertEqual(billing.reduction('percent',50,101),51)
    def order(self,plan=None):
        k=self.call('/api/cabinet/orders',dict(plan=plan or self.p),self.b)['id']
        with self.s.db() as db:return dict(db.execute('SELECT * FROM orders WHERE id=?',(k,)).fetchone())
    def hook(self,e,status=200,key=None,stamp=None):
        raw,sig=lab_provider.signed(key or self.key,e,stamp)
        return self.call('/api/hooks/stripe-test',raw,None,status,{'Stripe-Signature':sig})
    def me(self):return self.call('/api/cabinet',client=self.b)
    def test_isolation_revoke_and_limit(self):
        x=self.order()
        self.call('/api/cabinet',client=self.a,status=401)
        self.call('/api/state',client=self.b,status=401)
        self.call('/api/billing',dict(op='configure'),self.b,401)
        self.call('/api/cabinet/orders/'+x['id'],client=self.other,status=404)
        self.call('/api/cabinet/cancel',dict(id=x['id']),self.other,409)
        self.call('/api/cabinet/pay',dict(id=x['id']),self.b,403)
        self.call('/api/cabinet/orders',dict(plan=self.p,amount=1),self.b,400)
        self.assertEqual(self.call('/api/cabinet',client=self.other)['orders'],[])
        self.assertNotIn(self.codes[0],str(self.call('/api/state',client=self.a)))
        self.control(op='revoke',customer=self.users[0])
        self.call('/api/cabinet',client=self.b,status=401)
        self.hook(lab_provider.event(x),409)
        for _ in range(10):self.call('/api/cabinet/login',dict(code=self.codes[0]),status=401)
        self.call('/api/cabinet/login',dict(code=self.codes[0]),status=429)
    def test_race_renew_and_restart(self):
        x=self.order();e=lab_provider.event(x)
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results=list(pool.map(self.hook,[e]*6))
        self.assertEqual(sum(r.get('state')=='paid' for r in results),1)
        start=self.me()
        self.assertTrue(start['active'])
        self.assertEqual(start['expires'],start['orders'][0]['paid']+30*86400)
        self.assertEqual(start['quota'],4000)
        fresh=copy.deepcopy(e);fresh['id']='evt_new'
        self.assertTrue(self.hook(fresh)['duplicate'])
        fresh['data']['object']['amount_total']+=1;self.hook(fresh,409)
        second=self.order(self.alt)
        self.hook(lab_provider.event(second))
        self.assertEqual(self.me()['expires'],start['expires']+10*86400)
        self.assertEqual(self.me()['plan'],self.alt)
        self.assertFalse(self.s.report()['ledger'])
        self.stop();self.s=server.Store(self.path,self.key);self.start()
        self.assertTrue(self.hook(e)['duplicate'])
        self.assertEqual(len(self.me()['orders']),2)
        public=self.call(self.me()['portal'].replace('/portal/','/api/subscription/'))
        self.assertFalse({'orders','payment','amount','currency','session','code','email','ledger','price','inbox'} & public.keys())
        self.assertNotIn(x['id'],str(public))
        self.call('/api/cabinet/login',dict(code=self.me()['subscription'].split('/')[-1]),status=401)
    def test_signature_window(self):
        ts=server.now()
        with patch.object(billing,'now',return_value=ts):
            for delta in (-300,300):
                with self.subTest(delta=delta):
                    event=lab_provider.event(self.order())
                    self.hook(event,401,stamp=ts+(-301 if delta<0 else 301))
                    self.assertEqual(self.hook(event,stamp=ts+delta)['state'],'paid')

    def test_signature_second_rollover(self):
        event=lab_provider.event(self.order())
        ts=server.now()
        with patch.object(billing,'now',return_value=ts):
            self.hook(event,401,stamp=ts+301)
        with patch.object(billing,'now',return_value=ts+1):
            self.assertEqual(self.hook(event,stamp=ts+301)['state'],'paid')

    def test_signature_binding(self):
        e=lab_provider.event(self.order())
        self.hook(e,401,key=secrets.token_bytes(32));self.hook(e,401,stamp=server.now()-600)
        self.hook(e,401,stamp=server.now()+600)
        raw,sig=lab_provider.signed(self.key,e)
        self.call('/api/hooks/stripe-test',raw,status=401)
        self.call('/api/hooks/stripe-test',raw+b' ',status=401,headers={'Stripe-Signature':sig})
        for k,v in [('amount_total',1),('currency','eur'),('id','cs_test_other'),('metadata',{}),('client_reference_id','missing'),('payment_status','unpaid')]:
            bad=copy.deepcopy(e);bad['data']['object'][k]=v
            self.hook(bad,409)
        e['livemode']=True;self.hook(e,400)
        self.assertFalse(self.me()['active'])
    def test_changed_terms_expiry(self):
        x=self.order()
        self.call('/api/cabinet/orders',dict(plan=self.alt),self.b,409)
        self.s.change('plans',self.p,dict(name='changed',price=3,days=7))
        self.hook(lab_provider.event(x),409)
        self.assertEqual(self.me()['orders'][0]['amount'],35000)
        y=self.order()
        with patch('billing.now',return_value=y['deadline']+1):
            self.assertEqual(self.hook(lab_provider.event(y))['state'],'expired')
        self.assertFalse(self.me()['active'])
        z=self.order()
        self.s.action('customers',self.users[0],'toggle',{})
        self.hook(lab_provider.event(z),409)
        self.call('/api/cabinet/orders',dict(plan=self.p),self.b,403)
    def test_atomic_rollback_and_duplicate_payment(self):
        e=lab_provider.event(self.order())
        with self.s.db() as c:c.execute("CREATE TRIGGER force_failure BEFORE UPDATE OF expires ON customers BEGIN SELECT RAISE(ABORT,'rollback');END")
        self.hook(e,409)
        self.assertEqual(self.me()['orders'][0]['state'],'pending')
        with self.s.db() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM payment_events').fetchone()[0],0)
            c.execute('DROP TRIGGER force_failure')
        self.hook(e);before=self.me()['expires']
        y=lab_provider.event(self.order());y['data']['object']['payment_intent']=e['data']['object']['payment_intent']
        self.hook(y,409)
        self.assertEqual(before,self.me()['expires'])
    def test_optin_and_disabled(self):
        billing.tick(self.s);self.assertFalse(self.me()['inbox'])
        self.call('/api/cabinet/consent',dict(opt_in=True),self.b)
        billing.tick(self.s);billing.tick(self.s)
        self.assertEqual(len(self.me()['inbox']),1)
        self.hook(lab_provider.event(self.order()))
        self.assertEqual(len(self.me()['inbox']),2)
        self.call('/api/cabinet/consent',dict(opt_in=False),self.b)
        self.hook(lab_provider.event(self.order()))
        self.assertEqual(len(self.me()['inbox']),2)
        self.control(op='configure',checkout=False,notifications=False)
        self.call('/api/cabinet/orders',dict(plan=self.p),self.b,403)
        self.call('/api/cabinet/consent',dict(opt_in=True),self.b,403)
        d=self.path.with_suffix('.ordinary')
        server.Store(d)
        with self.assertRaises(billing.Fault):server.Store(d,self.key)
        with self.assertRaises(billing.Fault):server.Store(self.path,secrets.token_bytes(32))

    def test_chat(self):
        import lab_chat
        def send(text,kind='private'):
            return lab_chat.run(self.path,self.key,{'chat':{'type':kind,'id':1},'from':{'id':1},'text':text})
        self.call('/api/cabinet/chat',dict(op='pair'),self.b,403)
        self.call('/api/cabinet/consent',dict(opt_in=True),self.b)
        start='/start '+self.call('/api/cabinet/chat',dict(op='pair'),self.b)['code']
        with self.assertRaises(billing.Fault):send(start,'group')
        send(start)
        with self.assertRaises(billing.Fault):send(start)
        self.hook(lab_provider.event(self.order()))
        self.assertEqual(send('/poll'),[dict(method='sendMessage',chat_id=1,text='Подписка обновлена')])
        self.assertEqual(send('/poll'),[])
        self.call('/api/cabinet/consent',dict(opt_in=False),self.b)
        with self.assertRaises(billing.Fault):send('/poll')
    def test_cli(self):
        import subprocess
        path=self.path.with_suffix('.key')
        path.write_bytes(self.key);path.chmod(0o600)
        for op in ('failed','expired','paid'):
            order=self.order()
            subprocess.run([sys.executable,'-B',str(Path(lab_provider.__file__)),op,str(path),'--db',str(self.path),
                '--order',order['id'],'--port',str(self.http.server_port)],check=True,stdout=subprocess.PIPE)
            self.assertEqual(self.me()['orders'][0]['state'],op)
            self.assertEqual(self.me()['active'],op=='paid')
        public=self.call('/api/subscription/'+self.me()['subscription'].split('/')[-1])
        for name in ['orders','inbox','price','amount','payment','currency','code_hash','code','email']:
            self.assertNotIn(name,public)
