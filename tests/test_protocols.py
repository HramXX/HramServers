import sys,json,base64,secrets,unittest,urllib.parse
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
import test_integration as base
import server,node_agent,profile_node,client_formats

class Protocols(unittest.TestCase):
    setUp=base.Integration.setUp
    tearDown=base.Integration.tearDown
    req=base.Integration.req
    def test_pq(self):
        s=self.store
        s.change('customers',None,dict(name='A',enabled=True,expires=server.now()+5000))
        with s.db() as c:secret=c.execute('SELECT secret FROM customers').fetchone()[0]
        args=dict(name='PQ',host='pq.example',region='Lab',port=8443,enabled=True,wire='pq',transport='tls')
        n=s.change('nodes',None,args)
        with self.assertRaises(ValueError):s.change('nodes',n['id'],dict(args,transport='reality'))
        with self.assertRaises(ValueError):s.change('nodes',n['id'],dict(args,wire='tcp'))
        import node_setup
        with self.assertRaises(ValueError):node_setup.pq_pin('xray','26.12.31','0'*64)
        self.assertFalse(s.subscription(secret)['links'])
        path='/api/node/'+n['id']+'/config'
        h={'Authorization':'Bearer '+n['token'],'X-Hram-Profiles':'1'}
        self.req(path,headers=h,expect=403)
        h['X-Hram-PQ']='1'
        cfg=node_agent.validate_remote(self.req(path,headers=h))
        with self.assertRaises(ValueError):node_agent.render_config(cfg,'cert','key',server.now())
        report=dict(revision=cfg['revision'],runtime='running',binary='26.12.31',pq=secrets.token_urlsafe(1184))
        self.req(path[:-6]+'report',dict(report,pq=secrets.token_urlsafe(64)),headers=h,expect=400)
        self.req(path[:-6]+'report',report,headers=h)
        self.assertNotIn(report['pq'],str(s.report()))
        data=server.Store(s.path).subscription(secret)
        self.assertIn('mlkem768x25519plus.native.1rtt.',data['links'][0])
        for fmt in ('sing-box','mihomo'):self.assertIsNone(client_formats.generate(data,fmt))
        self.req(path[:-6]+'report',dict(report,pq=secrets.token_urlsafe(1184)),headers=h,expect=400)
        s.action('nodes',n['id'],'rotate',{})
        self.assertFalse(s.subscription(secret)['links'])

    def test_ss2022(self):
        s=self.store
        u=s.change('customers',None,dict(name='QA',enabled=True,expires=server.now()+5000))['id']
        args=dict(name='SS',host='ss.example',region='Lab',port=8443,enabled=True,wire='ss2022',transport='aead')
        n=s.change('nodes',None,args)
        for mode in ['tls','reality']:
            with self.assertRaises(ValueError):s.change('nodes',n['id'],dict(args,transport=mode))
        path='/api/node/'+n['id']+'/config'
        h={'Authorization':'Bearer '+n['token'],'X-Hram-Profiles':'1'}
        self.req(path,headers=h,expect=403)
        h['X-Hram-SS2022']='1'
        def read():return node_agent.validate_remote(self.req(path,headers=h))
        a=read()
        self.assertEqual(a,read())
        self.assertNotEqual(a['master'],a['users'][0]['id'])
        for v in [a['master'],a['users'][0]['id']]:
            self.assertEqual(len(base64.b64decode(v,validate=True)),16)
            self.assertNotIn(v,str(s.report()))
        s.action('customers',u,'rotate',{})
        b=read();self.assertNotEqual(a['users'],b['users']);self.assertEqual(a['master'],b['master'])
        token=s.action('nodes',n['id'],'rotate',{})['token']
        self.req(path,headers=h,expect=401)
        h['Authorization']='Bearer '+token
        self.assertNotEqual(b['master'],read()['master'])

    def test_protocols(self):
        s=self.store
        uid=s.change('customers',None,dict(name='QA',enabled=True,expires=server.now()+5000))['id']
        def secret():
            with s.db() as c:return c.execute('select secret from customers').fetchone()[0]
        nodes={}
        for i,w in enumerate(('tcp','trojan','vmess')):
            args=dict(name=w,host=w+'.example',region='Lab',port=443,enabled=True,wire=w)
            if w=='trojan':args.update(transport='reality',sni='target.example',pub=secrets.token_urlsafe(32),sid=secrets.token_hex(8))
            n=nodes[w]=s.change('nodes',None,args)
            if i:
                path='/api/node/'+n['id']+'/config'
                h={'Authorization':'Bearer '+n['token'],'X-Hram-Profiles':'1'}
                self.req(path,headers=h,expect=403)
                h['X-Hram-Protocols']='1'
                cfg=node_agent.validate_remote(self.req(path,headers=h))
                self.assertEqual(cfg['wire'],w)
                with self.assertRaises(ValueError):s.change('nodes',n['id'],dict(args,transport='tls' if w=='trojan' else 'reality',sni='target.example',pub=secrets.token_urlsafe(32),sid=secrets.token_hex(8)))
        with self.assertRaises(ValueError):profile_node.set_profile(s.path,nodes['trojan']['id'],'tls')
        def check():
            data=s.subscription(secret())
            ids=set()
            for link,(w,n) in zip(data['links'],nodes.items(),strict=True):
                v=s.node_sync(n['id'],n['token'])['users'][0]['id']
                self.assertEqual(v,json.loads(base64.b64decode(link[8:]))['id'] if w=='vmess' else urllib.parse.urlsplit(link).username)
                for fmt in client_formats.FORMATS:
                    cfg=client_formats.generate(data,fmt,n['id'])
                    self.assertEqual(json.dumps(cfg).count(v),1)
                ids.add(v)
            self.assertEqual(len(ids),3)
            return ids
        old=check()
        s=server.Store(s.path)
        self.assertEqual(check(),old)
        previous=secret()
        s.action('customers',uid,'rotate',{})
        self.assertIsNone(s.subscription(previous))
        self.assertFalse(old & check())
