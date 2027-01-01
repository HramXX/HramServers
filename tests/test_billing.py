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
