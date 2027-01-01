import io,os,sys,tempfile,unittest,zipfile,subprocess,json,hashlib,secrets
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import release,node_join as j,node_setup as ns

class Join(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup);self.w=Path(d.name)
    def test_pins(self):
        with self.assertRaises(ValueError):j.platform_pin('Linux','arm64')
        pin=j.platform_pin('Linux','x86_64')
        binary=b'test ELF'
        f=io.BytesIO()
        with zipfile.ZipFile(f,'w') as z:z.writestr('xray',binary)
        data=f.getvalue()
        pin.update(size=len(data),archive=ns.digest(data),binary=ns.digest(binary),length=len(binary))
        self.assertEqual(j.extract(pin,data),binary)
        for change in [dict(binary='f'*64),dict(archive='f'*64),dict(size=1),dict(length=1)]:
            with self.assertRaises(ValueError):j.extract(dict(pin,**change),data)
    def test_bundle(self):
        key=self.w/'private'
        subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(key)],check=True)
        release.build(ROOT,self.w/'out',key)
        with zipfile.ZipFile(self.w/'out/panel.zip') as z:
            script=z.read('join.sh')
        self.assertNotIn(b'PRIVATE KEY',script)
        code=script.split(b"<<'HRAM_BOOTSTRAP'\n")[1].split(b'\nHRAM_BOOTSTRAP')[0]
        def verify(code):
            return subprocess.run([sys.executable,'-IB','-X','utf8','-','verify'],input=code,capture_output=True)
        good=verify(code)
        self.assertEqual(good.returncode,0,good.stderr)
        self.assertIn(b'Ed25519',good.stdout)
        i=code.rindex(b'join_entry(')
        start=code.index(b'UEsDB',i)+10
        bad=code[:start]+(b'A' if code[start]!=65 else b'B')+code[start+1:]
        self.assertNotEqual(verify(bad).returncode,0)
    def test_repeat(self):
        sid=secrets.token_urlsafe(32)
        self.assertTrue(j.matches(self.w,{'id':'1'},sid,b'binary') is False)
        (self.w/'settings.json').write_text('{"id":"1"}')
        (self.w/'private').mkdir()
        (self.w/'private/token').write_text(sid)
        (self.w/'xray').write_bytes(b'binary')
        self.assertTrue(j.matches(self.w,{'id':'1'},sid,b'binary'))
        self.assertFalse(j.matches(self.w,{'id':'1'},'rotated',b'binary'))
        self.assertFalse(j.matches(self.w,{'id':'1'},sid,b'changed'))

    def test_read_token_fails_closed(self):
        import warnings,getpass
        def fallback(*args):
            warnings.warn('echo',getpass.GetPassWarning)
        with patch.object(sys.stdin,'isatty',return_value=True),patch.object(getpass,'getpass',side_effect=fallback):
            with self.assertRaises(getpass.GetPassWarning):ns.read_token()
    def test_lock_version(self):
        base=self.w/'node';base.mkdir()
        cur=base/('v-'+'a'*20);cur.mkdir()
        (cur/'VERSION').write_text('1.2.0-rc.9')
        (cur/'settings.json').write_text(json.dumps(dict(panel='https://example.org',id='1',trust='abc')))
        with patch.object(ns,'ownership'),patch.object(os,'readlink',return_value=cur.name):
            def find(pin):return j.existing(base,'https://example.org','1',pin)
            self.assertEqual(find('abc'),cur)
            with self.assertRaises(ValueError):find('def')
            (cur/'VERSION').write_text('99.0.0')
            with self.assertRaises(ValueError):find('abc')
    def test_pipe_https(self):
        import ssl,threading,server,shlex,shutil
        key=self.w/'key';cert=self.w/'ca.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],capture_output=True,check=True)
        srv=server.serve(server.Store(self.w/'qa.db'),0)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
        srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        self.addCleanup(srv.server_close);self.addCleanup(srv.shutdown)
        panel='https://127.0.0.1:'+str(srv.server_port)
        private=self.w/'sign'
        subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(private)],check=True)
        pem=subprocess.check_output(['openssl','pkey','-in',str(private),'-pubout'])
        asset=release.join_script(ROOT,private,pem)
        js=(ROOT/'public/app.js').read_text(encoding='utf8')
        code=js[js.index('function joinCommand'):js.index('const drafts=')]
        def execute(pin):
            gen=code+'console.log(joinCommand(...process.argv.slice(1)))'
            cmd=subprocess.check_output(['node','-e',gen,panel,'10000000-0000-4000-9000-000000000000','/ca.pem',pin],text=True).strip()
            # Never run sudo in tests. Stop after the same signed verifier.
            download,guard=cmd.split(' | sudo ',1)
            argv=shlex.split(guard)
            self.assertEqual(argv[:2],['/bin/bash','-c'])
            self.assertTrue(argv[2].endswith('/bin/bash "$f" "$@"'))
            argv[2]=argv[2].replace('/bin/bash "$f" "$@"','/bin/bash "$f" verify')
            prefix=''
            if os.name=='nt':
                argv[2]=argv[2].replace('/var/tmp/','/tmp/')
                prefix='python3() { PATH="$ORIGINAL" "$PYEXE" "$@"; }\nexport -f python3\nexport ORIGINAL="$PATH"\n'
                gitcurl=Path(shutil.which('bash')).parents[2]/'mingw64/bin/curl.exe'
                if gitcurl.exists():download=shlex.quote(gitcurl.as_posix())+download[4:]
            command=prefix+download.replace('/ca.pem',shlex.quote(cert.as_posix()))+' | '+shlex.join(argv)
            return subprocess.run(['bash','-c',command],capture_output=True,timeout=25,env=dict(os.environ,PYEXE=Path(sys.executable).as_posix()))
        with patch.object(server,'JOIN',asset):
            result=execute(ns.digest(asset))
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn(b'Ed25519 OK',result.stdout)
            self.assertNotEqual(execute('f'*64).returncode,0)

    def test_generate_local(self):
        import contextlib
        out=io.StringIO();dest=self.w/'profile'
        with contextlib.redirect_stdout(out):
            j.generate_local('target.example',dest)
            with self.assertRaises(FileExistsError):j.generate_local('target.example',dest)
            with self.assertRaises(ValueError):j.generate_local('bad;name.example',self.w/'bad')
        profile=json.loads(ns.private(dest))
        self.assertNotIn(profile['private'],out.getvalue())
        self.assertEqual(set(json.loads(out.getvalue())),{'pub','sid','sni'})
