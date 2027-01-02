import json,sys,secrets,urllib.parse,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).parent))
import test_integration as base
import server,node_agent,node_setup,node_join,client_formats

class Tuic(unittest.TestCase):
    setUp=base.Integration.setUp
    tearDown=base.Integration.tearDown
    req=base.Integration.req
    def test_access(self):
        s=self.store
        u=s.change('customers',None,dict(name='QA',expires=server.now()+600,enabled=True))
        args=dict(name='South',host='test.example',port=443,enabled=True,region='Lab',wire='tuic')
        n=s.change('nodes',None,args)
        path='/api/node/'+n['id']+'/config'
        h={'Authorization':'Bearer '+n['token'],'X-Hram-Profiles':'1','X-Hram-Protocols':'1'}
        self.req(path,headers=h,expect=403)
        h['X-Hram-TUIC']='5'
        cfg=node_agent.validate_remote(self.req(path,headers=h))
        with self.assertRaises(ValueError):node_agent.render_config(cfg,'cert','key',0)
        with self.assertRaises(ValueError):s.change('nodes',n['id'],dict(args,transport='reality',sni='target.example',pub=secrets.token_urlsafe(32),sid=secrets.token_hex(8)))
        with s.db() as c:secret,cred=c.execute('select secret,credential from customers').fetchone()
        data=s.subscription(secret)
        link=urllib.parse.urlsplit(data['links'][0])
        self.assertEqual(link.scheme,'tuic')
        self.assertNotEqual(link.password,cred)
        self.assertEqual(link.password,cfg['users'][0]['password'])
        self.assertEqual(link.username,cfg['users'][0]['id'])
        self.assertNotEqual(link.username,cred)
        with s.db() as db:
            old=db.execute('select credential from hy_keys').fetchone()[0]
            self.assertNotIn(old,link.geturl())
        self.assertNotIn(u['id'],link.geturl())
        self.assertNotIn(link.password,json.dumps(s.report()))
        self.req('/s/'+secret+'/xray',expect=404,raw=True)
        for fmt in ('sing-box','mihomo'):
            raw=json.dumps(self.req('/s/'+secret+'/'+fmt))
            self.assertIn(link.password,raw)
            self.assertNotIn('insecure',raw)
        s.action('customers',u['id'],'rotate',{})
        fresh=self.req(path,headers=h)['users'][0]
        self.assertNotEqual(fresh['id'],link.username)
        self.assertNotEqual(fresh['password'],link.password)
        self.req('/s/'+secret,expect=404,raw=True)

    def test_pins(self):
        with self.assertRaises(ValueError):node_join.extract(node_setup.SING,b'invalid')
        with self.assertRaises(ValueError):node_join.extract(dict(node_setup.SING,size=4),b'fake')

    def test_enrollment_selection(self):
        import types,contextlib,tempfile
        args=types.SimpleNamespace(id=server.uid(),panel='https://test.example',ca=None,tls_ca=None,
                                   cert=None,key=None,reality=None)
        cfg=dict(host='host.example',port=443,wire='tuic')
        token=server.token()
        factory=tempfile.TemporaryDirectory
        with contextlib.ExitStack() as stack:
            root=Path(stack.enter_context(factory()))
            def mock(obj,name,**kw):return stack.enter_context(patch.object(obj,name,**kw))
            mock(node_join.platform,'system',return_value='Linux')
            mock(node_join.platform,'machine',return_value='x86_64')
            mock(node_setup,'read_token',return_value=token)
            mock(node_setup,'authenticate',return_value=cfg)
            mock(node_join,'materials')
            mock(node_join.tempfile,'TemporaryDirectory',side_effect=lambda **kw:factory(dir=root))
            current=mock(node_join,'existing',return_value=None)
            get=mock(node_join,'obtain',side_effect=lambda p,c: b'meter' if p==node_setup.HY2 else b'fixture')
            stack.enter_context(patch.dict(node_setup.HY2,size=5,binary=node_setup.digest(b'meter')))
            def install(a,auth):
                self.assertEqual(Path(a.meter).read_bytes(),b'meter')
                self.assertEqual(Path(a.binary).name,'sing-box')
                self.assertNotIn(token,str(vars(a)))
                self.assertEqual(a.sha256,node_setup.SING['binary'])
                node_setup.stage(root/'stage',a,auth[0],cfg,Path(a.binary).read_bytes(),b'test')
            stage=mock(node_setup,'install',side_effect=install)
            node_join.enroll(args,'trust')
            self.assertEqual([call.args[0] for call in get.call_args_list],[node_setup.SING,node_setup.HY2])
            self.assertEqual((root/'stage'/'hysteria').read_bytes(),b'meter')
            current.return_value=root/'stage'
            args.key=current.return_value/'private/material'
            mock(node_join.subprocess,'run',return_value=types.SimpleNamespace(returncode=0))
            node_join.enroll(args,'trust')
            self.assertEqual(stage.call_count,1)

    def test_monotonic(self):
        import tuic_agent,hysteria_agent,tempfile
        with tempfile.TemporaryDirectory() as d:
            runner=tuic_agent.TuicRunner('unused',None,None,d,meter='unused')
            runner.owners={'a':'customer'}
            with patch.object(hysteria_agent.HysteriaRunner,'stats',return_value={'a':{'tx':5,'rx':8}}):
                runner.stats()
            for sample in [{},{'a':{'tx':4,'rx':9}},{'a':{'tx':9,'rx':-1}},{'a':{'tx':5,'rx':'8'}}]:
                with patch.object(hysteria_agent.HysteriaRunner,'stats',return_value=sample):
                    with self.assertRaises(ValueError):runner.stats()
