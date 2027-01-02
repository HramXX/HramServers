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
