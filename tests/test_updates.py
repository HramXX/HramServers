from contextlib import closing
import json,os,secrets,shutil,sqlite3,subprocess,sys,tempfile,unittest,zipfile,io,urllib.request,socket,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import hramctl as h,release,server

class Service:
    def __init__(self,manager,db):
        self.m=manager;self.db=db;self.failure=None;self.proc=None
    def worker(self,app,op,**kw):
        subprocess.run([sys.executable,'-B',str(app/'migrate.py'),op,str(self.db)],check=True,timeout=20,**kw)
    def snapshot(self,app,path):
        with path.open('xb') as f:self.worker(app,'export',stdout=f)
    def restore(self,app,path):
        with path.open('rb') as f:self.worker(app,'restore',stdin=f)
    def migrate(self,app):
        self.worker(app,'migrate')
        with closing(sqlite3.connect(self.db)) as c,c:c.execute('CREATE TABLE migrated(id INTEGER)')
        if self.failure=='crash':raise KeyboardInterrupt()
        if self.failure=='migration':raise RuntimeError('failed migration')
    def stop(self):
        if self.proc:
            self.proc.terminate();self.proc.wait(10);self.proc=None
    def start(self,v):
        if self.failure=='health' and v==NEW:raise RuntimeError('Bad health')
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        self.proc=subprocess.Popen([sys.executable,'-B',str(self.m.releases/v/'server.py'),'--db',str(self.db),'--port',str(port)])
        for _ in range(50):
            try:
                with urllib.request.urlopen('http://127.0.0.1:%s/healthz'%port,timeout=2) as r:
                    if json.load(r)==dict(version=v,ready=True):return
            except OSError:time.sleep(.1)
        raise RuntimeError('health failed')
OLD='1.2.0-rc.6'
NEW='1.2.0'
class Updates(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        b=Path(t.name);self.b=b
        cfg=b/'etc';cfg.mkdir()
        h.write(cfg/'settings.json',dict(auto=False,channel='stable'))
        m=self.m=h.Manager(b,cfg,None,self.get)
        m.s=Service(m,b/'app.db')
        self.addCleanup(m.s.stop)
        s=server.Store(m.s.db);s.init('qa',secrets.token_urlsafe(24))
        s.change('customers',None,dict(name='kept',enabled=True,expires=server.now()+2000,quota=777))
        m.active.write_text(OLD)
        (b/'backups').mkdir()
        for v in [OLD,NEW]:
            app=m.releases/v if v==OLD else b/'stage'
            (app/'public').mkdir(parents=True)
            for file in release.SOURCE:
                (app/file).parent.mkdir(exist_ok=True,parents=True)
                shutil.copyfile(ROOT/file,app/file)
            (app/'VERSION').write_text(v)
        key=b/'secret'
        subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(key)],check=True)
        subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(cfg/'release.pem')],check=True)
        release.build(b/'stage',b/'out',key)
        self.rows=[dict(tag_name='v'+NEW,draft=False,prerelease=False),dict(tag_name='v1.3.0-beta.2',draft=False,prerelease=True)]
    def get(self,url,limit):
        if url==h.API:return json.dumps(self.rows).encode()
        self.assertTrue(url.startswith('https://github.com/HramXX/HramServers/releases/download/'))
        return (self.b/'out'/url.rsplit('/',1)[1]).read_bytes()
    def preserved(self):
        self.assertEqual(self.m.current(),OLD)
        self.assertFalse(self.m.pending.exists())
        with closing(sqlite3.connect(self.m.s.db)) as c,c:
            self.assertEqual(c.execute('SELECT name,quota FROM customers').fetchone(),('kept',777))
            self.assertFalse(c.execute("SELECT name FROM sqlite_master WHERE name='migrated'").fetchone())
    def test_import(self):
        import import_db
        target=self.b/'imported'
        import_db.transfer(self.m.s.db,target,'newadmin',secrets.token_urlsafe(24))
        with closing(sqlite3.connect(target)) as c:
            self.assertEqual(c.execute('SELECT login FROM admin').fetchone()[0],'newadmin')
            self.assertEqual(c.execute('SELECT quota FROM customers').fetchone()[0],777)
        self.preserved()
    def test_boot(self):
        self.m.s.failure='crash'
        with self.assertRaises(KeyboardInterrupt):self.m.run('update')
        self.m.recover(boot=True)
        self.assert_recovery('миграция',True)
        self.preserved()
    def assert_recovery(self,phase,boot):
        s=h.read(self.m.status)
        self.assertEqual(s['current'],OLD)
        self.assertNotIn('available',s)
        self.assertIn(phase,s['recovery']['reason'])
        self.assertEqual(s['recovery']['boot'],boot)
        self.assertGreater(s['recovery']['at'],0)
        self.assertNotIn('SECRET',str(s))
    def test_backup_recovery(self):
        for boot in (False,True):
            h.write(self.m.pending,dict(old=OLD,phase='backup',detail='SECRET'))
            h.write(self.m.status,dict(state='Доступно',available=NEW))
            self.m.recover(boot=boot)
            self.assert_recovery('копирование',boot)
            self.m.s.stop()
            self.preserved()
    def test_license(self):
        self.m.run('update')
        app=self.m.releases/NEW
        with zipfile.ZipFile(app/'source.zip') as src:
            self.assertEqual(set(src.namelist()),set(release.SOURCE))
            for name in ('LICENSE','THIRD_PARTY.txt'):
                self.assertEqual(src.read(name),(ROOT/name).read_bytes())
                self.assertEqual((app/name).read_bytes(),src.read(name))
        (self.b/'stage/LICENSE').write_text('changed')
        with self.assertRaises(ValueError):release.source_zip(self.b/'stage')
    def test_success(self):
        self.assertEqual(h.latest('preview',self.get),'1.3.0-beta.2')
        self.m.run('timer');self.preserved()
        self.m.run('update');self.assertEqual(self.m.current(),NEW)
        self.assertEqual(server.Store(self.m.s.db).report()['customers'][0]['quota'],777)
        with self.assertRaises(ValueError):self.m.apply(OLD,b'')
    def test_auto(self):
        h.write(self.m.conf/'settings.json',dict(auto=True,channel='stable'))
        self.m.run('timer');self.assertEqual(self.m.current(),NEW)
    def test_signature(self):
        (self.b/'out/manifest.sig').write_bytes(bytes(64))
        with self.assertRaisesRegex(ValueError,'signature'):self.m.run('update')
        self.preserved()
    def test_hash(self):
        (self.b/'out/panel.zip').write_bytes(b'wrong')
        with self.assertRaisesRegex(ValueError,'Hash'):self.m.run('update')
        self.preserved()
    def test_replay(self):
        self.rows[0]['tag_name']='v1.2.1'
        with self.assertRaisesRegex(ValueError,'mismatch'):self.m.run('update')
        self.rows[0]['tag_name']='v1.1.0'
        with self.assertRaisesRegex(ValueError,'Downgrade'):self.m.run('update')
        self.preserved()
    def test_crash(self):
        self.m.s.failure='crash'
        with self.assertRaises(KeyboardInterrupt):self.m.run('update')
        self.assertTrue(self.m.pending.exists())
        (self.m.conf/'settings.json').write_text('{}')
        self.m.recover()
        self.assertEqual(h.read(self.m.conf/'settings.json')['channel'],'stable')
        self.preserved()
    def test_health(self):
        self.m.s.failure='health'
        with self.assertRaises(RuntimeError):self.m.run('update')
        self.assert_recovery('проверка запуска',False)
        self.preserved()
    def test_migration(self):
        self.m.s.failure='migration'
        with self.assertRaises(RuntimeError):self.m.run('update')
        self.preserved()
    def test_archive(self):
        for i,name in enumerate(['../outside','/abs','a\\b','badlink']):
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,'w') as z:
                entry=zipfile.ZipInfo(name)
                if name=='badlink':entry.external_attr=0o120777<<16
                z.writestr(entry,b'x')
            with self.assertRaisesRegex(ValueError,'Bad path|Special file'):h.extract(buf.getvalue(),self.b/str(i),NEW)
        for url in ['http://github.com','https://github.com.invalid','https://127.0.0.1']:
            with self.assertRaises(ValueError):h.allowed(url)
