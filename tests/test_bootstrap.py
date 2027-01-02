import hashlib,http.server,io,json,os,shutil,sqlite3,subprocess,sys,tempfile,threading,unittest,zipfile
from unittest.mock import patch
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import bootstrap as b,release

class Bootstrap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d=tempfile.TemporaryDirectory();cls.addClassCleanup(d.cleanup)
        cls.work=w=Path(d.name)
        cls.version=(ROOT/'VERSION').read_text().strip()
        for name in ('sign','other'):
            subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(w/name)],check=True)
        release.build(ROOT,w/'out',w/'sign')
        cls.assets={f.name:f.read_bytes() for f in (w/'out').iterdir()}
        cls.pem=subprocess.check_output(['openssl','pkey','-in',str(w/'sign'),'-pubout'])
        class Fixture(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                data=cls.assets[self.path[1:]]
                self.send_response(200);self.send_header('Content-Length',str(len(data)));self.end_headers()
                self.wfile.write(data)
        srv=http.server.ThreadingHTTPServer(('127.0.0.1',0),Fixture)
        cls.url='http://127.0.0.1:'+str(srv.server_port)+'/'
        cls.addClassCleanup(srv.server_close);cls.addClassCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever,daemon=True).start()

    def pipe(self,pem=None):
        script=release.render(ROOT,self.version,pem or self.pem,self.url)
        self.assets['install.sh']=script
        bash=shutil.which('bash')
        self.assertIsNotNone(bash)
        command='curl -fsSL '+self.url+'install.sh | bash -s -- verify'
        if os.name=='nt':
            # Git Bash has no python3 in /usr/bin. Only bridge interpreter lookup.
            command="""python3() { PATH="$ORIGINAL" "$PYEXE" "$@"; }
export -f python3
export ORIGINAL="$PATH"
"""+command
        run=subprocess.run([bash,'-c',command],capture_output=True,timeout=40,
                           env=dict(os.environ,PYEXE=Path(sys.executable).as_posix(),PYTHONUTF8='1'))
        return run.returncode,run.stdout+run.stderr

    def test_pipe(self):
        official=(self.work/'out/install.sh').read_bytes()
        self.assertIn(('releases/download/v'+self.version+'/').encode(),official)
        self.assertNotIn(b'PRIVATE KEY',official)
        status,output=self.pipe()
        self.assertEqual(status,0,output)
        self.assertIn(b'SHA-256',output)
        foreign=subprocess.check_output(['openssl','pkey','-in',str(self.work/'other'),'-pubout'])
        self.assertNotEqual(self.pipe(foreign)[0],0)
        package=self.assets['panel.zip']
        try:
            self.assets['panel.zip']=package[:-1]
            self.assertNotEqual(self.pipe()[0],0)
        finally:self.assets['panel.zip']=package
        for name in ('manifest.sig','manifest.json','panel.zip'):
            original=self.assets[name]
            try:
                self.assets[name]=bytes([original[0]^1])+original[1:]
                status,output=self.pipe()
                self.assertNotEqual(status,0)
                self.assertIn(b'SHA-256' if name=='panel.zip' else b'Ed25519',output)
            finally:self.assets[name]=original
        self.assertEqual(self.pipe()[0],0)

    def test_repeat_older_panel(self):
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as d:
            w=Path(d)
            (w/'active').write_text('1.2.0-rc.6')
            (w/'release.pem').write_bytes(self.pem)
            (w/'origin').write_text('')
            out=io.StringIO()
            def service(cmd,**kwargs):
                self.assertEqual(cmd[:2],['systemctl','is-active'])
                return subprocess.CompletedProcess(cmd,0,'active')
            with patch.object(b,'BASE',w),patch.object(b,'CONFIG',w),patch.object(b,'JOURNAL',w/'journal'),patch.object(subprocess,'run',service),patch.object(b,'get',return_value=b'{"version":"1.2.0-rc.6","ready":true}'),redirect_stdout(out):
                b.install(w,None,self.pem,'1')
            for label in ['Установленная версия панели · 1.2.0-rc.6','Обновление не выполнялось','sudo hramctl update']:
                self.assertIn(label,out.getvalue())
            self.assertEqual((w/'active').read_text(),'1.2.0-rc.6')

    def test_preflight(self):
        b.check_os(dict(ID='debian',VERSION_ID='12'),'x86_64')
        for info,arch in [({},'x86_64'),(dict(ID='ubuntu',VERSION_ID='24.04'),'arm64')]:
            with self.assertRaises(ValueError):b.check_os(info,arch)
        with patch.object(shutil,'which',return_value=None),self.assertRaisesRegex(ValueError,'openssl'):b.deps()
        data=io.BytesIO()
        with zipfile.ZipFile(data,'w') as z:z.writestr('../escape','x')
        with self.assertRaises(ValueError):b.unpack(data.getvalue(),self.work/'target')

    def test_install_retry_and_preservation(self):
        with tempfile.TemporaryDirectory() as d:
            w=Path(d);base=w/'base';etc=w/'etc';db=w/'data.db'
            b.download(w,self.version,self.pem,self.url)
            import access,secrets,server
            session=secrets.token_urlsafe(32)
            calls=[]
            def run(args,cwd,stdin,check,env):
                self.assertEqual(cwd,w/'src')
                self.assertEqual(args[2:4],['lifecycle.py','install'])
                self.assertEqual(args[5],hashlib.sha256(self.pem).hexdigest())
                calls.append(args)
                if len(calls)==1:raise subprocess.CalledProcessError(1,args)
                base.mkdir();etc.mkdir()
                (base/'active').write_text(self.version)
                (etc/'release.pem').write_bytes(self.pem)
                (etc/'origin').write_text('')
                import server,secrets
                store=server.Store(db);store.init('owner',secrets.token_urlsafe(22))
                with store.db() as c:access.issue_session(c,access.account(c,'owner'),session)
                store.change('customers',None,dict(name='QA',enabled=True,expires=server.now()+86400))
            with patch.object(b,'BASE',base),patch.object(b,'CONFIG',etc),patch.object(b,'JOURNAL',w/'journal'),patch.object(b,'diagnose'),patch.object(subprocess,'run',run):
                with self.assertRaises(subprocess.CalledProcessError):b.install(w,io.StringIO('\n'),self.pem,'1')
                b.install(w,io.StringIO('\n'),self.pem,'1')
                before=db.read_bytes()
                b.install(w,None,self.pem,'1')
                with self.assertRaises(ValueError):b.install(w,None,b'wrong','1')
                self.assertEqual(before,db.read_bytes());self.assertEqual(len(calls),2)
                with server.Store(db).db() as c:self.assertTrue(access.resolve(c,access.digest(session),False).owner)

    def test_proxy(self):
        import ssl
        with patch.object(ssl,'SSLContext') as ctx,patch.object(subprocess,'run') as run:
            for arg in ('https://a.example','https://a.example:80','https://a.example:4183','https://a.example:443'):
                with self.assertRaises(ValueError):b.proxy_example(arg,'/a','/b')
            with self.assertRaises(ValueError):b.proxy_example('https://a.example:8443','/a;','/b')
            ctx.assert_not_called();run.assert_not_called()

    def test_https_transition(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'origin';path.write_bytes(b'')
            origin='https://panel.example:8443'
            seen=[]
            def restart():seen.append(path.read_text())
            with patch.object(b,'probe',side_effect=[{},ValueError('wrong instance')]),self.assertRaisesRegex(ValueError,'wrong instance'):
                b.transition(path,origin,None,restart)
            self.assertEqual(seen,[origin,''])
            self.assertEqual(path.read_bytes(),b'')
            with patch.object(b,'probe'):
                b.transition(path,origin,None,restart)
                b.transition(path,origin,None,restart)
            self.assertEqual(seen,[origin,'',origin])

    def test_combined_requires_https(self):
        root=self.work/'clean'
        exists=Path.exists
        def isolated(path):
            if not path.is_relative_to(root):raise PermissionError(str(path))
            return exists(path)
        with (patch.object(Path,'exists',isolated),
              patch.multiple(b,BASE=root/'base',CONFIG=root/'etc',JOURNAL=root/'journal'),
              patch.object(b,'probe') as probe,
              patch.object(b,'Path',side_effect={'/opt/hramnode':root/'node'}.__getitem__),
              patch.object(subprocess,'run') as run):
            for url in ['', 'http://localhost', 'https://example.org:65536','https://a/abc']:
                with self.assertRaisesRegex(ValueError,'HTTPS'):b.install(root,io.StringIO(url+'\n'),self.pem,'2')
            run.assert_not_called()
            probe.assert_not_called()

    def test_node_options(self):
        with patch.object(b,'probe'),patch.object(subprocess,'run') as run:
            b.node(io.StringIO('\nid\n/opt/xray\n26\nabc\n2\n/root/local.json\n'),ROOT,'https://localhost')
            args=run.call_args.args[0]
            self.assertIn('--reality',args);self.assertNotIn('--token',args)
            with self.assertRaises(ValueError):b.node(io.StringIO('http://host\n'),ROOT,'')

    @unittest.skipUnless(sys.platform=='linux','Linux controlling terminal')
    def test_pipe_tty(self):
        # Substitute only the privileged OS boundary, keep download and /dev/tty.
        code=release.render(ROOT,self.version,self.pem,self.url)
        probe=b'''
def fake_install(work,tty,pem,mode):
    assert tty.isatty() and mode=='1' and (work/'src/lifecycle.py').is_file()
    subprocess.run([sys.executable,'-c',"import sys;assert sys.stdin.isatty() and input()=='qaowner';print('TTY_PASS')"],stdin=tty,check=True)
install=fake_install
def main(version,pem,url):
    with tempfile.TemporaryDirectory() as d:
        download(Path(d),version,pem,url)
        interactive(Path(d),pem)
'''
        self.assets['install.sh']=code.replace(b'\nentry(',probe+b'\nentry(')
        result=subprocess.run(['script','-qec','curl -fsSL '+self.url+'install.sh | bash','/dev/null'],
            input=b'1\nqaowner\n',capture_output=True,timeout=20)
        self.assertIn(b'TTY_PASS',result.stdout)
