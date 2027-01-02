import unittest,sys,tempfile,urllib.parse as url,hashlib,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import server,node_agent

class Profiles(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        self.db=server.Store(Path(d.name)/'qa.db')
        self.base=dict(name='QA / node',region='lab',host='qa.example',port=8443,enabled=True)
        self.n=self.db.change('nodes',None,self.base)
        self.db.change('customers',None,dict(name='Test',expires=server.now()+3600,enabled=True))
        with self.db.db() as c:self.secret=c.execute('select secret from customers').fetchone()[0]
    def config(self):return self.db.node_sync(self.n['id'],self.n['token'])
    def test_wire(self):
        prev=self.config()
        self.assertNotIn('wire',prev)
        self.assertEqual(prev['revision'],server.digest(json.dumps({k:prev[k] for k in ['port','enabled','users']},sort_keys=True)))
        for wire in ['vision','grpc','xhttp','tcp']:
            self.db.change('nodes',self.n['id'],dict(self.base,wire=wire))
            cfg=node_agent.validate_remote(self.config())
            self.assertEqual(cfg.get('wire','tcp'),wire)
            self.assertEqual(prev['revision']==cfg['revision'],wire=='tcp')
            params=url.parse_qs(url.urlsplit(self.db.subscription(self.secret)['links'][0]).query)
            self.assertEqual(params['type'],['tcp' if wire=='vision' else wire])
            stream=node_agent.render_config(cfg,'cert','key',0)['inbounds'][0]
            self.assertEqual(stream['streamSettings']['network'],'raw' if wire in ('vision','tcp') else wire)
            self.assertEqual('flow' in params,wire=='vision')
            self.assertEqual('flow' in stream['settings']['users'][0],wire=='vision')
            with self.assertRaises(ValueError):node_agent.validate_remote(dict(cfg,wire='bad'))
    def test_invalid(self):
        for v in ('udp','vision+grpc',{},None):
            with self.assertRaises(ValueError):self.db.change('nodes',self.n['id'],dict(self.base,wire=v))
