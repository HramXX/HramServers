import unittest, json, urllib.request, urllib.error, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
import test_integration as base
import server

class Exports(unittest.TestCase):
    setUp=base.Integration.setUp
    tearDown=base.Integration.tearDown
    def request(self,url,status=200):
        try:r=urllib.request.urlopen(self.base+url,timeout=5)
        except urllib.error.HTTPError as e:r=e
        with r:
            self.assertEqual(r.status,status)
            self.assertEqual(r.headers['Cache-Control'],'no-store')
            self.assertEqual(r.headers['Referrer-Policy'],'no-referrer')
            text=r.read().decode()
            if status!=200:
                self.assertNotIn(self.uuid,text)
                return
            self.assertNotIn(self.secret,text)
            return json.loads(text)
    def test_reality(self):
        import client_formats
        link='vless://example@qa.invalid:443?type=tcp&security=reality&fp=chrome&sni=test.invalid&pbk=public&sid=0000#QA'
        out=client_formats.outbound('mihomo',link,1)
        self.assertTrue(out['reality-opts']['support-x25519mlkem768'])
        self.assertEqual(out['reality-opts']['short-id'],'0000')
        self.assertEqual(out['servername'],'test.invalid')
        self.assertNotIn('skip-cert-verify',out)
    def test_formats(self):
        def add(name,wire,scope='A'):
            return self.store.change('nodes',None,dict(name=name,wire=wire,scope=scope,region='QA',host=name.split()[-1]+'.qa.example',port=443,enabled=True))['id']
        mine=[add('Label '+w,w) for w in ['tcp','vision','grpc','xhttp']]
        other=add('Private','tcp','B')
        def customer(team):
            u=self.store.change('customers',None,dict(name='User '+team,team=team,expires=server.now()+7200,enabled=True))
            with self.store.db() as c:return c.execute('select id,secret,credential from customers where id=?',(u['id'],)).fetchone()
        uid,self.secret,self.uuid=customer('A')
        _,b,foreign=customer('B')
        url='/s/'+self.secret
        for fmt,count in [('xray',4),('sing-box',3),('mihomo',4)]:
            path=url+'/'+fmt
            cfg=self.request(path)
            payload=json.dumps(cfg)
            self.assertEqual(payload.count(self.uuid),count)
            self.assertNotIn(foreign,payload)
            self.assertNotIn('Private',payload)
            self.assertNotIn('0.0.0.0',payload)
            self.assertNotIn('insecure',payload)
            self.request(path+'/'+other,404)
            self.request('/s/'+b+'/'+fmt+'/'+mine[0],404)
            self.request(path+'/'+mine[-1],404 if fmt=='sing-box' else 200)
            self.assertEqual(json.dumps(self.request(path+'/'+mine[0])).count(self.uuid),1)
        self.request(url+'/unknown',404)
        with self.store.db() as c:
            c.execute('update customers set quota=500 where id=?',(uid,))
            c.execute('insert into traffic values (?,?,?,?,?)',(mine[0],'test',uid,250,250))
        for fmt in ['xray','sing-box','mihomo']:self.request(url+'/'+fmt,404)
        with self.store.db() as c:c.execute('update customers set quota=0,expires=? where id=?',(server.now()-1,uid))
        self.request(url+'/mihomo',404)
        with self.store.db() as c:c.execute('update customers set expires=? where id=?',(server.now()+3600,uid))
        self.store.action('customers',uid,'toggle',{})
        self.request(url+'/xray',404)
        self.store.action('customers',uid,'toggle',{})
        self.store.action('customers',uid,'rotate',{})
        for fmt in ['xray','sing-box','mihomo']:self.request(url+'/'+fmt,404)
