import unittest,secrets,sys,tempfile,time,json,urllib.request,http.cookiejar,sqlite3,hashlib,contextlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import server,access,test_integration as integration

class Access(unittest.TestCase):
    setUp=integration.Integration.setUp
    tearDown=integration.Integration.tearDown
    req=integration.Integration.req
    login=integration.Integration.login
    plan=integration.Integration.plan
    customer=integration.Integration.customer
    node=integration.Integration.node
    def test_openapi(self):
        path='/api/openapi.json'
        self.req(path,expect=401)
        self.login()
        doc=self.req(path)
        self.assertEqual(doc['openapi'],'3.1.0')
        for name in ('customers','plans','finance','queue','stats','nodes'):
            for prefix in ('/api/','/api/export/'):
                url=prefix+name
                schema=doc['paths'][url]['get']['responses']['200']['content']['application/json']['schema']
                self.assertIsInstance(self.req(url),list if schema['type']=='array' else dict)
        for private in ('/api/access','/api/settings','/api/billing','/api/node/'):
            self.assertNotIn(private,json.dumps(doc))
        self.assertEqual(doc['paths']['/api/nodes']['post']['x-scopes'],['nodes.write','nodes.secret'])
        self.assertEqual(doc['paths']['/api/customers/{id}/rotate']['post']['x-scopes'],['customers.write','customers.secret'])
        self.assertEqual(doc['paths']['/api/export/queue']['get']['x-scopes'],['customers.read','export'])
        w=self.key('plans.read','plans.write')
        plan={'name':'Synthetic','days':30,'price':1234}
        route='/api/plans'
        self.assertEqual(set(doc['paths'][route]['post']['requestBody']['content']['application/json']['schema']['required']),set(plan))
        created=self.req(route,plan,headers=w)
        self.assertEqual(set(created),{'id'})
        self.req(route+'/'+created['id']+'/delete',{},headers=w)
        a=self.change('issue',label='docs',days=1,scopes=['customers.read'])
        h={'Authorization':'Bearer '+a['token']}
        data=self.req(path,headers=h)
        self.assertEqual(set(data['paths']),{path,'/api/state','/api/customers','/api/queue'})
        self.assertNotIn(a['token'],str(data))
        for url,ops in data['paths'].items():
            self.assertEqual(set(ops),{'get'})
            self.req(url,headers=h)
        self.req('/api/nodes',headers=h,expect=403)
        self.change('revoke',id=a['id'])
        self.req(path,headers=h,expect=401)

    def switch(self):
        self.client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def change(self,op,expect=200,**kw):
        return self.req('/api/access',dict(op=op,**kw),expect)
    def key(self,*scopes):
        a=self.change('issue',label='job',days=2,scopes=list(scopes))
        return {'Authorization':'Bearer '+a['token']}
    def staff(self,role='observer',scopes=None):
        self.password=secrets.token_urlsafe(26)
        r=self.change('add',role=role,scopes=scopes or ['customers.read'],login='worker',password=self.password)
        self.owner=self.client;self.switch()
        self.req('/api/login',dict(login='worker',password=self.password))
        return r['id']
    def test_cabinet_owner(self):
        self.login()
        hdr=self.key('finance.read','finance.write')
        self.req('/api/billing',dict(op='configure',notifications=True,checkout=False),expect=403,headers=hdr)
        self.staff()
        self.req('/api/billing',dict(op='issue',customer=server.uid()),expect=403)
        data=self.req('/api/state')
        self.assertNotIn('commerce',data)
        self.assertNotIn('orders',data)
    def test_read_matrix_and_export(self):
        self.login();p=self.plan();customer=self.customer(p);n=self.node()
        self.req('/api/ledger',dict(amount=200,customer=customer,note='book'))
        self.store.node_sync(n['id'],n['token'],dict(traffic=[dict(run=server.uid(),customer=customer,up=771,down=112)]))
        for area in access.AREAS:
            hdr=self.key(area+'.read')
            data=self.req('/api/state',headers=hdr)
            self.assertEqual(data['audit'],[]);self.assertNotIn('access',data)
            self.assertNotIn('token_hash',str(data));self.assertNotIn(n['token'],str(data))
            for name in access.AREAS:
                self.req('/api/'+name,headers=hdr,expect=200 if area==name else 403)
                self.req('/api/'+name,headers={'Authorization':'Bearer hsk_'+secrets.token_urlsafe(32)},expect=401)
                if name!=area:self.assertFalse(data['ledger' if name=='finance' else name])
            for path in ['/api/stats','/api/export/'+area,'/api/customers/'+customer+'/subscription','/api/access']:
                self.req(path,expect=403,headers=hdr)
            for row in data['customers']+data['nodes']:
                for key in ['up','down','eligible','profile','secret','credential']:self.assertNotIn(key,row)
            if area=='customers':self.assertNotIn('plan_name',data['customers'][0])
            export=self.key(area+'.read','export')
            self.req('/api/export/'+area,headers=export)
            self.req('/api/export/'+('plans' if area!='plans' else 'nodes'),headers=export,expect=403)
        stats=self.key('customers.read','stats.read')
        self.assertEqual(self.req('/api/stats',headers=stats)['customers'][0]['up'],771)
        self.assertEqual(self.req('/api/stats',headers=stats)['nodes'],[])
        self.assertEqual(self.req('/api/queue',headers=stats)[0]['id'],customer)
        self.req('/api/export/queue',headers=stats,expect=403)
    def test_write_matrix(self):
        self.login();p=self.plan();c=self.customer(p);n=self.node()['id']
        rows={'customers':('/api/customers/'+c+'/renew',dict(days=1)),
              'plans':('/api/plans/'+p,dict(name='Changed',days=10,price=2500)),
              'finance':('/api/ledger',dict(customer=c,amount=10,note='test')),
              'nodes':('/api/nodes/'+n+'/toggle',{})}
        for area,(path,payload) in rows.items():
            read=self.key(area+'.read')
            self.req(path,payload,403,read)
            self.req(path,payload,401,{'Authorization':'Bearer hsk_'+secrets.token_urlsafe(32)})
            write=self.key(area+'.read',area+'.write')
            for name,(url,b) in rows.items():self.req(url,b,200 if name==area else 403,write)
            for url in ['/api/access','/api/settings','/api/customers/'+c+'/rotate','/api/nodes/'+n+'/rotate','/api/nodes']:
                self.req(url,{},403,write)
        self.req('/api/customers/'+c+'/subscription',headers=self.key('customers.read','customers.secret','stats.read'))
        self.req('/api/nodes/'+n+'/rotate',{},headers=self.key('nodes.read','nodes.write','nodes.secret','customers.read','customers.secret','stats.read'))
        self.req('/api/batch',dict(ids=[c],op='pause'),403,self.key('customers.read'))
        self.req('/api/invoices',dict(customer=c,amount=20),403,self.key('finance.read'))
        actors=[x['actor'] for x in self.req('/api/state')['audit']]
        self.assertTrue(any(a.startswith('api/job #') for a in actors))
    def test_employee_direct_api_and_revocation(self):
        self.login();p=self.plan();c=self.customer(p)
        ident=self.staff('operator',['customers.read','customers.write'])
        self.req('/api/customers/'+c+'/renew',dict(days=3))
        self.req('/api/customers/'+c+'/subscription',expect=403)
        self.req('/api/access',dict(op='edit',id=ident,role='admin'),403)
        self.req('/api/customers/'+c,dict(plan=p),403)
        self.req('/api/settings',{},403)
        self.req('/api/nodes',{},403)
        self.req('/api/access',expect=403)
        other=self.client;self.client=self.owner
        self.assertIn('operator/worker #'+ident,[x['actor'] for x in self.req('/api/state')['audit']])
        self.change('edit',id=ident,role='observer',scopes=['plans.read'])
        self.client=other;self.req('/api/state',expect=401)
        self.req('/api/login',dict(login='worker',password=self.password))
        self.req('/api/customers',expect=403)
        self.client=self.owner;self.change('disable',id=ident)
        self.client=other;self.req('/api/state',expect=401)
        self.req('/api/login',dict(login='worker',password=self.password),401)
        self.client=self.owner;self.change('remove',id=ident)
    def test_owner_and_limits(self):
        self.login()
        for op in ('remove','edit','disable','signout'):
            self.change(op,403,id='owner',role='observer',scopes=['plans.read'])
        self.change('add',403,login='test',role='observer',scopes=['customers.read'])
        self.change('add',403,login='admin2',role='owner',scopes=['plans.read'])
        self.change('add',400,login='admin2',role='observer',scopes=['plans.read','plans.write'])
        first=self.client
        for _ in range(3):self.switch();self.login()
        sessions=self.req('/api/access')['sessions'];self.assertEqual(len(sessions),3)
        active=self.client;self.client=first;self.req('/api/state',expect=401)
        self.client=active;self.change('revoke_session',id=self.req('/api/state')['me']['session'])
        self.req('/api/state',expect=401)
        self.login()
        with self.store.db() as db:db.execute('UPDATE web_sessions SET seen=0')
        self.req('/api/state',expect=401)
    def test_tokens(self):
        self.login()
        for scopes in [[],['owner'],['plans.write'],['customers.read','nodes.secret'],['nodes.read','nodes.write','nodes.secret'],['customers.read','customers.secret']]:
            self.change('issue',400,label='job',days=1,scopes=scopes)
        for days in [0,91]:self.change('issue',400,label='job',days=days,scopes=['customers.read'])
        a=self.change('issue',label='job',days=1,scopes=['customers.read'])
        old={'Authorization':'Bearer '+a['token']}
        self.req('/api/state',headers=old)
        checksum=hashlib.sha256(a['token'].encode()).hexdigest()
        with self.store.db() as c:self.assertEqual(c.execute('SELECT digest FROM api_keys').fetchone()[0],checksum)
        state=json.dumps(self.req('/api/state'))
        self.assertNotIn(a['token'],state);self.assertNotIn(checksum,state)
        r=self.change('rotate',id=a['id'])
        self.req('/api/state',expect=401,headers=old)
        fresh={'Authorization':'Bearer '+r['token']}
        self.req('/api/state',headers=fresh)
        self.change('revoke',id=a['id'])
        self.req('/api/state',expect=401,headers=fresh)
        hdr=self.key('plans.read')
        with self.store.db() as c:c.execute('UPDATE api_keys SET expires=0')
        self.req('/api/state',expect=401,headers=hdr)
        self.req('/api/state',expect=401,headers={'Authorization':'Bearer invalid'})
    def test_old_database(self):
        self.login();c=self.customer(self.plan());n=self.node()
        with self.store.db() as db:
            for table in ('web_sessions','api_keys','staff'):db.execute('DROP TABLE '+table)
            db.execute('ALTER TABLE audit DROP COLUMN actor')
            db.execute('INSERT INTO sessions VALUES(?,?)',(server.digest('legacy'),server.now()+60))
        new=server.Store(self.store.path)
        self.assertEqual(new.report()['customers'][0]['id'],c)
        self.assertEqual(new.node_sync(n['id'],n['token'])['users'][0]['customer'],c)
        self.req('/api/state',expect=401)
        self.login()
        with new.db() as db:
            self.assertFalse(db.execute('SELECT * FROM sessions').fetchone())
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')

    def test_reminder_lifecycle(self):
        self.login();customer=self.customer(self.plan())
        ro=self.key('customers.read')
        rw=self.key('customers.read','customers.write','export')
        entry=self.req('/api/queue',headers=ro)[0]
        b=dict(id=customer,expires=entry['expires'],expired=False,done=True)
        self.req('/api/reminders',b,403,ro)
        self.req('/api/reminders',b,headers=rw)
        self.assertTrue(self.req('/api/export/queue',headers=rw)[0]['handled'])
        self.req('/api/customers/'+customer+'/renew',dict(days=2),headers=rw)
        self.assertIsNone(self.req('/api/queue',headers=rw)[0]['handled'])
        self.req('/api/reminders',b,409,rw)
        self.req('/api/customers/'+customer+'/toggle',{},headers=rw)
        self.assertEqual(self.req('/api/queue',headers=ro),[])

    def test_unauthorized_sensitive_routes(self):
        for url in ['/api/state','/api/access','/api/session','/api/customers','/api/nodes','/api/plans','/api/finance','/api/queue','/api/stats','/api/export/queue','/api/customers/0/subscription']:
            self.req(url,expect=401)
        for url in ['/api/access','/api/customers','/api/nodes','/api/plans','/api/invoices','/api/ledger','/api/batch','/api/settings','/api/reminders']:
            self.req(url,{},401)
    def test_admin_is_not_owner(self):
        self.login()
        user=self.staff('admin',sorted(access.ALL))
        self.req('/api/access',expect=403)
        self.req('/api/access',dict(op='issue',scopes=['customers.read'],label='forbidden',days=2),403)
        self.req('/api/settings',dict(company='wrong',public_url=''),403)
        self.req('/api/access',dict(op='remove',id='owner'),403)
        a=self.req('/api/state')
        self.assertEqual(a['me']['role'],'admin')
        self.assertNotIn('updates',a)
        self.assertNotIn('access',a)
        self.assertNotIn('public_url',a['settings'])
        self.assertEqual(a['audit'],[])
    def test_password_and_restore(self):
        import manage
        self.login()
        secret=self.key('plans.read')
        user=self.staff()
        client=self.client;self.client=self.owner
        new=secrets.token_urlsafe(24)
        self.change('edit',id=user,role='observer',password=new,scopes=['plans.read'])
        self.client=client
        self.req('/api/state',expect=401)
        self.req('/api/login',dict(login='worker',password=self.password),401)
        self.req('/api/login',dict(login='worker',password=new))
        self.assertEqual(self.req('/api/state')['me']['scopes'],['plans.read'])
        target=self.store.path.with_suffix('.offline')
        manage.snapshot(self.store.path,target)
        with contextlib.closing(sqlite3.connect(target)) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM web_sessions').fetchone()[0],0)
            self.assertEqual(c.execute('SELECT count(*) FROM api_keys').fetchone()[0],0)
        self.req('/api/plans',headers=secret)
