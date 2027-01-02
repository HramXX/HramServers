from contextlib import closing
import base64, concurrent.futures, http.cookiejar, json, sqlite3, sys, unittest, urllib.request, urllib.error
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import test_integration, manage, mfa

class MFA(unittest.TestCase):
    req=test_integration.Integration.req
    def setUp(self):
        test_integration.Integration.setUp(self)
        self.addCleanup(test_integration.Integration.tearDown,self)
        self.clock=patch.object(mfa,'now',return_value=1800000000)
        self.ts=self.clock.start();self.addCleanup(self.clock.stop)
        self.auth=dict(login='test',password=self.pw)
        self.req('/api/login',self.auth)
    def browser(self):
        self.client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def enroll(self):
        self.key=self.req('/api/mfa',dict(op='begin',password=self.pw))['secret']
        self.assertFalse(self.req('/api/mfa')['enabled'])
        self.pin=mfa.totp(self.key,self.ts.return_value//30)
        self.codes=self.req('/api/mfa',dict(op='confirm',code=self.pin))['codes']
        self.assertEqual(len(set(self.codes)),10)
    def challenge(self):return self.req('/api/login',self.auth,202)['challenge']
    def test_vectors(self):
        secret=base64.b32encode(b'12345678901234567890').decode()
        for stamp,pin in [(59,'94287082'),(1111111109,'07081804'),(1111111111,'14050471'),(1234567890,'89005924'),(2000000000,'69279037'),(20000000000,'65353130')]:
            self.assertEqual(mfa.totp(secret,stamp//30,8),pin)
    def test_challenge(self):
        self.enroll();self.browser()
        ch=self.challenge();first=self.client
        self.req('/api/state',expect=401)
        self.ts.return_value+=30
        body=dict(challenge=ch,code=mfa.totp(self.key,self.ts.return_value//30))
        self.browser();self.req('/api/login/mfa',body,401)
        self.client=first
        self.req('/api/login/mfa',body,403,headers={'Origin':'https://other.invalid'})
        self.req('/api/login/mfa',body)
        self.req('/api/login/mfa',body,401)
        self.req('/api/login/mfa',dict(body,challenge=self.challenge()),401)
        self.assertTrue(self.req('/api/mfa')['enabled'])
    def test_expiry_limits(self):
        self.enroll();self.browser();ch=self.challenge()
        self.ts.return_value+=121
        self.req('/api/login/mfa',dict(challenge=ch,code=self.codes[0]),401)
        ch=self.challenge()
        for _ in range(5):self.req('/api/login/mfa',dict(challenge=ch,code='bad'),401)
        self.req('/api/login',self.auth,429)
        self.ts.return_value+=121
        self.req('/api/login/mfa',dict(challenge=self.challenge(),code=self.codes[0]))
    def test_races(self):
        self.enroll();self.ts.return_value+=30
        for code in [self.codes[0],mfa.totp(self.key,self.ts.return_value//30)]:
            attempts=[]
            for _ in range(2):
                self.browser();ch=self.challenge()
                attempts.append((self.client,ch))
            def send(item):
                client,ch=item
                r=urllib.request.Request(self.base+'/api/login/mfa',data=json.dumps(dict(challenge=ch,code=code)).encode(),headers={'X-Hram-Request':'1'})
                try:
                    with client.open(r) as res:return res.status
                except urllib.error.HTTPError as err:err.close();return err.code
            with concurrent.futures.ThreadPoolExecutor(2) as pool:self.assertEqual(sorted(pool.map(send,attempts)),[200,401])
    def test_permissions(self):
        self.req('/api/access',dict(op='add',login='helper',password=self.pw,role='observer',scopes=['customers.read']))
        token=self.req('/api/access',dict(op='issue',label='test',days=1,scopes=['customers.read']))['token']
        self.req('/api/mfa',expect=403,headers={'Authorization':'Bearer '+token})
        self.enroll();owner=self.client;sid=self.req('/api/mfa')['current']
        self.browser();self.req('/api/login',dict(self.auth,login='helper'))
        self.assertFalse(self.req('/api/mfa')['enabled'])
        self.req('/api/mfa',dict(op='revoke',id=sid),403)
        self.req('/api/mfa',dict(op='disable',subject='owner',password=self.pw,code=self.pin),403)
        self.client=owner;self.assertTrue(self.req('/api/mfa')['enabled'])
        self.browser();self.req('/api/login/mfa',dict(challenge=self.challenge(),code=self.codes[1]))
        self.assertEqual(self.req('/api/mfa')['remaining'],9)
        self.req('/api/mfa',dict(op='revoke',id=sid))
        second=self.client;self.client=owner;self.req('/api/mfa',expect=401)
        self.client=second
        for op in ['regenerate','disable']:
            self.ts.return_value+=30
            b=dict(op=op,password=self.pw,code=mfa.totp(self.key,self.ts.return_value//30))
            self.req('/api/mfa',dict(b,password='bad'),403)
            self.req('/api/mfa',b)
            if op=='regenerate':
                self.assertEqual(self.req('/api/mfa')['remaining'],10)
                self.req('/api/login/mfa',dict(challenge=self.challenge(),code=self.codes[2]),401)
        self.assertFalse(self.req('/api/mfa')['enabled'])
    def test_enrollment(self):
        self.req('/api/mfa',dict(op='begin',password='wrong'),403)
        secret=self.req('/api/mfa',dict(op='begin',password=self.pw))['secret']
        first=self.client
        self.browser();self.req('/api/login',self.auth)
        b=dict(op='confirm',code=mfa.totp(secret,self.ts.return_value//30))
        self.req('/api/mfa',b,403)
        self.client=first;self.ts.return_value+=300
        b['code']=mfa.totp(secret,self.ts.return_value//30)
        self.req('/api/mfa',b,403)
        self.assertFalse(self.req('/api/mfa')['enabled'])
    def test_local_reset(self):
        import runpy
        self.enroll()
        with patch.object(sys,'argv',['manage.py','reset-mfa',str(self.store.path),'test']),patch('sys.stdin.isatty',return_value=True),patch('builtins.input',return_value='test'),patch('getpass.getpass',side_effect=['wrong',self.pw]):
            with self.assertRaises(ValueError):runpy.run_path(manage.__file__,run_name='__main__')
            self.assertTrue(self.req('/api/mfa')['enabled'])
            runpy.run_path(manage.__file__,run_name='__main__')
        self.req('/api/mfa',expect=401)
        self.req('/api/login',self.auth)
        self.assertFalse(self.req('/api/mfa')['enabled'])
    def test_transfer(self):
        import import_db, secrets, server
        self.enroll()
        self.challenge()
        src=Path(self.store.path);before=src.read_bytes()
        dest=src.with_name('replacement.db');pw=secrets.token_urlsafe(24)
        import_db.transfer(src,dest,'new-owner',pw)
        self.assertTrue(before==src.read_bytes())
        self.assertFalse(self.key.encode() in dest.read_bytes())
        self.http.store=server.Store(dest)
        with self.http.store.db() as c:
            for table in ('mfa','mfa_pending','mfa_codes','mfa_limits','mfa_challenges'):
                self.assertEqual(c.execute('SELECT COUNT(*) FROM '+table).fetchone()[0],0)
        self.browser()
        self.req('/api/login',self.auth,401)
        self.req('/api/login',dict(login='new-owner',password=pw))
        self.assertFalse(self.req('/api/mfa')['enabled'])

    def test_signout(self):
        ident=self.req('/api/access',dict(op='add',login='helper',password=self.pw,role='observer',scopes=['customers.read']))['id']
        owner=self.client
        self.auth['login']='helper'
        def signout():
            staff=self.client;self.client=owner
            self.req('/api/access',dict(op='signout',id=ident))
            self.client=staff
            self.req('/api/mfa',expect=401)
        self.browser();self.req('/api/login',self.auth)
        self.req('/api/mfa',dict(op='begin',password=self.pw))
        signout()
        with self.store.db() as c:self.assertFalse(c.execute('SELECT 1 FROM mfa_pending WHERE subject=?',(ident,)).fetchone())
        self.req('/api/login',self.auth);self.enroll()
        old=self.challenge();signout()
        self.req('/api/login/mfa',dict(challenge=old,code=self.codes[0]),401)
        self.req('/api/login/mfa',dict(challenge=self.challenge(),code=self.codes[0]))
        self.assertTrue(self.req('/api/mfa')['enabled'])

    def test_policy(self):
        self.enroll()
        for path in ['/api/state','/api/mfa','/api/access','/api/export/customers']:
            data=str(self.req(path));self.assertNotIn(self.key,data);self.assertNotIn(self.codes[0],data)
        self.assertNotIn(self.codes[0].encode(),Path(self.store.path).read_bytes())
        self.req('/api/mfa',dict(op='disable',password=self.pw,code=self.codes[0]),403)
        self.browser();old=self.challenge()
        self.http.instance='different-process'
        self.req('/api/login/mfa',dict(challenge=old,code=self.codes[0]),401)
        dest=Path(self.temp.name)/'backup'
        manage.snapshot(self.store.path,dest)
        with closing(sqlite3.connect(dest)) as c:
            for table in ['web_sessions','mfa_challenges','mfa_pending','mfa_codes']:
                self.assertEqual(c.execute('select count(*) from '+table).fetchone()[0],0)
            self.assertEqual(c.execute('select count(*) from mfa').fetchone()[0],1)
        manage.reset_mfa(self.store.path,'test',self.pw)
        with self.store.db() as c:
            self.assertFalse(c.execute('select * from web_sessions').fetchall())
            self.assertTrue(c.execute("select 1 from audit where actor='local-cli'").fetchone())
        self.req('/api/login',self.auth)
