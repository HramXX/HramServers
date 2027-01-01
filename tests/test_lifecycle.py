import tempfile,unittest,sys,os,zipfile,io
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import lifecycle as lc
class Sandbox(lc.Setup):
    def account(self):return None

class Lifecycle(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.setup=Sandbox(Path(t.name))
        for p in self.setup.paths:p.parent.mkdir(exist_ok=True,parents=True)
        if os.name=='posix':
            mock=patch('lifecycle.os.chown');mock.start();self.addCleanup(mock.stop)
    def partial(self):
        s=self.setup;s.begin()
        s.create(s.base);s.create(s.data,mode=0o700)
        (s.data/'grid.db').write_bytes(b'kept')
        s.create(next(iter(s.files)),b'managed')
        return s
    def test_partial_retry(self):
        s=self.partial();saved=s.archive(s.data)
        s.detach()
        self.assertEqual((saved/'grid.db').read_bytes(),b'kept')
        s.begin()
        self.assertFalse(s.data.exists())
        s.detach()
    def test_conflict_before_install(self):
        s=self.setup;s.etc.mkdir()
        with self.assertRaises(ValueError):s.begin()
        self.assertFalse(s.journal.exists())
    def test_conflicting_file(self):
        s=self.partial();p=next(iter(s.files))
        p.write_bytes(b'changed')
        with self.assertRaises(ValueError):s.detach()
        self.assertTrue(s.base.exists());self.assertTrue(s.data.exists())
    def test_archive_collision(self):
        s=self.partial()
        s.archive(s.data).mkdir()
        with self.assertRaises(ValueError):s.detach()
        self.assertTrue(s.base.exists())
    def test_partial_detach(self):
        s=self.partial()
        s.state['phase']='detaching';s.save()
        s.base.rename(s.archive(s.base))
        s.detach()
        self.assertTrue((s.archive(s.data)/'grid.db').exists())
    def test_source(self):
        with zipfile.ZipFile(io.BytesIO(lc.source_zip(ROOT))) as z:
            self.assertEqual(z.read('LICENSE'),(ROOT/'LICENSE').read_bytes())
            self.assertEqual(z.read('THIRD_PARTY.txt'),(ROOT/'THIRD_PARTY.txt').read_bytes())
            self.assertTrue({'install.sh','lifecycle.py','linux/hramservers.service'}<=set(z.namelist()))

    def test_failed_admin_then_retry(self):
        import types,contextlib,subprocess,hashlib
        from unittest.mock import MagicMock
        s=self.setup
        (s.root/'run/systemd/system').mkdir(parents=True)
        key=s.root/'public.pem'
        subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(s.root/'temp')],check=True)
        subprocess.run(['openssl','pkey','-in',str(s.root/'temp'),'-pubout','-out',str(key)],check=True)
        pin=hashlib.sha256(key.read_bytes()).hexdigest()
        fakegroup=types.SimpleNamespace(getgrnam=MagicMock(side_effect=KeyError))
        real=subprocess.run
        def show(cmd,*a,**kw):
            if cmd[0]=='systemctl':return types.SimpleNamespace(stdout='not-found')
            return real(cmd,*a,**kw)
        def fail(*args,**kwargs):
            if args[0]=='runuser':raise RuntimeError('cancelled')
        with contextlib.ExitStack() as c:
            c.enter_context(patch.dict(sys.modules,grp=fakegroup))
            c.enter_context(patch('builtins.input',return_value='operator'))
            c.enter_context(patch.object(sys.stdin,'isatty',return_value=True))
            c.enter_context(patch('lifecycle.shutil.which',return_value='/bin/tool'))
            c.enter_context(patch('lifecycle.shutil.chown'))
            c.enter_context(patch('lifecycle.socket.socket'))
            c.enter_context(patch('lifecycle.subprocess.run',side_effect=show))
            c.enter_context(patch('lifecycle.h.Linux.start'))
            r=c.enter_context(patch('lifecycle.run',side_effect=fail))
            with self.assertRaisesRegex(RuntimeError,'cancelled'):s.install(str(key),pin)
            self.assertFalse(any(p.exists() for p in s.paths))
            r.side_effect=None
            s.install(str(key),pin)
            app=s.base/'versions'/(s.base/'active').read_text()
            self.assertEqual((app/'LICENSE').read_bytes(),(ROOT/'LICENSE').read_bytes())
            self.assertEqual((app/'THIRD_PARTY.txt').read_bytes(),(ROOT/'THIRD_PARTY.txt').read_bytes())
            self.assertTrue((app/'source.zip').is_file())
            s.detach()

class PortChecks(unittest.TestCase):
    def test_live_listener(self):
        import socket
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            listener.bind(('127.0.0.1',0));listener.listen()
            with self.assertRaisesRegex(SystemExit,'занят'):
                lc.check_port(listener.getsockname()[1])
    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux TIME_WAIT semantics')
    def test_reuse_time_wait(self):
        import socket,errno
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            listener.bind(('127.0.0.1',0));listener.listen()
            address=listener.getsockname()
            with socket.create_connection(address,timeout=3) as client:
                conn,_=listener.accept()
                with conn:
                    conn.settimeout(3)
                    conn.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(1),b'')
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(conn.recv(1),b'')
        with socket.socket() as plain:
            with self.assertRaises(OSError) as e:plain.bind(address)
            self.assertEqual(e.exception.errno,errno.EADDRINUSE)
        lc.check_port(address[1])
