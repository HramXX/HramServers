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
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,DNS:localhost.localdomain,IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],capture_output=True,check=True)
        setup.check_tls(cert,key,'localhost',cert)
        with socket.socket() as busy:
            busy.bind(('127.0.0.1',0));busy.listen()
            port=busy.getsockname()[1]
            url='https://localhost.localdomain:'+str(port)
            args=[sys.executable,'-I',str(ROOT/'bootstrap.py'),'proxy',url,str(cert),str(key),'--ca',str(cert)]
            self.assertNotEqual(subprocess.run(args,capture_output=True).returncode,0)
        result=subprocess.run(args,capture_output=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn(b'proxy_pass http://127.0.0.1:4183',result.stdout)
        self.assertNotIn(b'PRIVATE KEY',result.stdout)
        args[4]='https://wrong.example:'+str(port)
        self.assertNotEqual(subprocess.run(args,capture_output=True).returncode,0)
        with self.assertRaises(subprocess.CalledProcessError):setup.check_tls(cert,key,'wrong.invalid',cert)
        self.db.init('owner',secrets.token_urlsafe(22))
        http=server.serve(self.db,0)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert,key)
        http.socket=ctx.wrap_socket(http.socket,server_side=True)
        thread=threading.Thread(target=http.serve_forever,daemon=True);thread.start()
        self.addCleanup(http.server_close);self.addCleanup(http.shutdown)
        panel='https://127.0.0.1:'+str(http.server_port)
        import bootstrap as boot
        with self.assertRaisesRegex(ValueError,'SSH'):boot.probe(panel,cert)
        with patch.object(server.HTTP,'dispatch',lambda h,m:h.respond(200,b'Welcome to nginx','text/html')):
            with self.assertRaisesRegex(ValueError,'nginx'):boot.probe(panel,cert)
        with patch.object(boot,'get',return_value=b'{}'),self.assertRaisesRegex(ValueError,'другой'):
            boot.probe(panel,cert,allow_ssh=True,local=True)
        with patch.object(socket,'getaddrinfo',side_effect=socket.gaierror()),self.assertRaisesRegex(ValueError,'DNS'):
            boot.probe(panel,cert)
        http.origin=panel
        self.assertEqual(boot.probe(panel,cert)['origin'],panel)
        with self.assertRaisesRegex(ValueError,'TLS'):boot.probe(panel)
        with self.assertRaisesRegex(ValueError,'origin'):boot.probe(panel.replace('127.0.0.1','localhost'),cert)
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
        new_token=self.db.action('nodes',ident,'rotate',{})['token']
        with self.assertRaises(urllib.error.HTTPError) as revoked:agent.config()
        revoked.exception.close()
        import node_join as join
        local=self.d/'local.json'
        with contextlib.redirect_stdout(io.StringIO()) as output:setup.generate(local,'target.example',443)
        self.db.change('nodes',ident,dict(name='qa',host='node.example',region='lab',enabled=True,port=8443,transport='reality',**json.loads(output.getvalue())))
        args=types.SimpleNamespace(panel=panel,id=ident,ca=str(cert),tls_ca=None)
        buf=io.StringIO()
        def stage(a,auth):
            key,remote=auth
            self.assertNotIn(key,str(vars(a)))
            self.assertNotIn('private',str(remote))
            setup.stage(self.d/'fresh',a,key,remote,Path(a.binary).read_bytes(),setup.private(a.reality))
        factory=tempfile.TemporaryDirectory
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(setup,'BASE',self.d/'unused'))
            stack.enter_context(patch.object(join.platform,'system',return_value='Linux'))
            stack.enter_context(patch.object(join.platform,'machine',return_value='x86_64'))
            stack.enter_context(patch.object(join,'local_path',return_value=str(local)))
            stack.enter_context(patch.object(join.tempfile,'TemporaryDirectory',side_effect=lambda **kw:factory(dir=self.d)))
            stack.enter_context(patch.object(setup,'read_token',side_effect=[token,new_token]))
            download=stack.enter_context(patch.object(join,'obtain',return_value=b'fixture'))
            installer=stack.enter_context(patch.object(setup,'install',side_effect=stage))
            stack.enter_context(contextlib.redirect_stdout(buf))
            http.origin=''
            with self.assertRaisesRegex(ValueError,'SSH'):join.enroll(args,'pin')
            setup.read_token.assert_not_called()
            http.origin=panel
            with self.assertRaises(urllib.error.HTTPError) as invalid:join.enroll(args,'pin')
            invalid.exception.close()
            download.assert_not_called();installer.assert_not_called()
            join.enroll(args,'pin')
            self.assertEqual((self.d/'fresh/private/token').read_text(),new_token)
            self.assertEqual((self.d/'fresh/private/material').read_bytes(),local.read_bytes())
            self.assertNotIn(new_token,buf.getvalue())
            self.assertNotIn(json.loads(local.read_bytes())['private'],buf.getvalue())
            client=node_agent.Client(panel,ident,new_token,cert)
            current=client.config()
            client.report(current['revision'],'')
            self.assertTrue(self.db.report()['nodes'][0]['synced'])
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
