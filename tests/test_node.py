import unittest,tempfile,sys,os,secrets,hashlib,ssl,threading,urllib.error,json,subprocess,types,socket,contextlib,io
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import server,node_agent,node_setup as setup

class NodeTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.d=Path(temp.name)
        self.db=server.Store(self.d/'qa.db')
        self.n=self.db.change('nodes',None,dict(host='node.example',port=8443,name='qa',region='lab',enabled=True))
    def test_digest_and_version(self):
        data=secrets.token_bytes(40)
        sha=setup.digest(data)
        setup.verify(data,sha,'26.12.22')
        with self.assertRaises(ValueError):setup.verify(data+b'x',sha,'26.12.22')
        exe=self.d/'fake';exe.write_bytes(data)
        with patch('node_setup.run',return_value=types.SimpleNamespace(stdout=b'Xray 26.12.21 test')):
            with self.assertRaises(ValueError):setup.check_binary(exe,sha,'26.12.22')
    def test_repeated_install(self):
        with patch('node_setup.BASE',self.d):
            with self.assertRaisesRegex(ValueError,'Existing installation'):
                if os.name=='posix':setup.install(types.SimpleNamespace(command='install'))
                else:setup.fresh([self.d])
    def test_reality(self):
        file=self.d/'local.json'
        with contextlib.redirect_stdout(io.StringIO()) as output:setup.generate(file,'target.example',443)
        data=json.loads(file.read_bytes())
        self.assertNotIn(data['private'],output.getvalue())
        args=dict(host='node.example',port=8443,name='qa',region='lab',enabled=True,transport='reality',**json.loads(output.getvalue()))
        self.db.change('nodes',self.n['id'],args)
        cfg=self.db.node_sync(self.n['id'],self.n['token'])
        self.assertNotIn(data['private'],str(cfg))
        node_agent.validate_local(cfg,'node.example',8443,data)
        with self.assertRaises(ValueError):node_agent.validate_local(cfg,'node.example',8444,data)
        args['sid']='invalid'
        with self.assertRaises(ValueError):self.db.change('nodes',self.n['id'],args)
        self.assertEqual(cfg,self.db.node_sync(self.n['id'],self.n['token']))
        args['transport']='tls';self.db.change('nodes',self.n['id'],args)
        self.assertNotIn('reality',self.db.node_sync(self.n['id'],self.n['token']))
    def test_https(self):
        cert=self.d/'chain.pem';key=self.d/'key.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],capture_output=True,check=True)
        setup.check_tls(cert,key,'localhost',cert)
        with self.assertRaises(subprocess.CalledProcessError):setup.check_tls(cert,key,'wrong.invalid',cert)
        http=server.serve(self.db,0)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert,key)
        http.socket=ctx.wrap_socket(http.socket,server_side=True)
        thread=threading.Thread(target=http.serve_forever,daemon=True);thread.start()
        self.addCleanup(http.server_close);self.addCleanup(http.shutdown)
        panel='https://127.0.0.1:'+str(http.server_port)
        ident=self.n['id'];token=self.n['token']
        with self.assertRaises(ValueError):setup.authenticate(panel.replace('https:','http:'),ident,token,cert)
        with self.assertRaises(urllib.error.URLError):setup.authenticate(panel,ident,token)
        with self.assertRaises(urllib.error.HTTPError) as denied:setup.authenticate(panel,ident,secrets.token_urlsafe(32),cert)
        self.assertEqual(denied.exception.code,401);denied.exception.close()
        cfg=setup.authenticate(panel,ident,token,cert)
        self.assertEqual(cfg['host'],'node.example')
        agent=node_agent.Client(panel,ident,token,cert)
        agent.runtime='idle';agent.version='26.12.22';agent.report(cfg['revision'],'')
        n=self.db.report()['nodes'][0]
        self.assertEqual(n['runtime'],'idle');self.assertTrue(n['synced'])
        self.db.action('nodes',ident,'rotate',{})
        with self.assertRaises(urllib.error.HTTPError) as revoked:agent.config()
        revoked.exception.close()
        with self.assertRaises(ValueError):node_agent.RejectRedirect().redirect_request()
    def test_rollback(self):
        current=[]
        def pointer(base,name):current.append(name)
        def start():
            if current[-1]=='new':raise RuntimeError('failed health')
        with self.assertRaises(RuntimeError):setup.switch(self.d,'new','old',start,pointer)
        self.assertEqual(current,['new','old']);self.assertFalse((self.d/'pending').exists())
        setup.switch(self.d,'working','old',start,pointer)
        self.assertEqual(current[-1],'working')
    def test_staged_credentials(self):
        token=secrets.token_urlsafe(32)
        args=types.SimpleNamespace(panel='https://panel.example',id=self.n['id'],version='26.12.22',sha256='0'*64,reality=True,ca=None,tls_ca=None,cert=None)
        dest=self.d/'v'
        setup.stage(dest,args,token,dict(port=443,host='node.example'),b'test',b'private')
        self.assertNotIn(token,(dest/'settings.json').read_text())
        self.assertEqual((dest/'private/token').read_text(),token)
        if os.name=='posix':self.assertEqual((dest/'private/token').stat().st_mode & 0o777,0o600)
