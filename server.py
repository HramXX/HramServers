"""HramServers control plane. Independent implementation; Python standard library."""
import billing,access,mfa
import argparse, base64, datetime as dt, hashlib, hmac, http.cookies, http.server, json, os, re, secrets, sqlite3, time, urllib.parse, uuid
from pathlib import Path
from contextlib import contextmanager
ROOT=Path(__file__).resolve().parent
VERSION=(ROOT/"VERSION").read_text().strip()
JOIN_FILE=ROOT/'join.sh'
JOIN=JOIN_FILE.read_bytes() if JOIN_FILE.is_file() and not JOIN_FILE.is_symlink() and JOIN_FILE.stat().st_size<=1048576 else None
def ss_key(seed,label):
    return base64.b64encode(hmac.digest(seed,label.encode(),'sha256')[:16]).decode()
def pq_id(row,credential):
    return str(uuid.UUID(bytes=hmac.digest(row['salt'],credential.encode(),'sha256')[:16],version=4))
SCHEMA="""
CREATE TABLE IF NOT EXISTS pq_nodes(node TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,salt BLOB NOT NULL,client TEXT);
CREATE TABLE IF NOT EXISTS ss_seeds(node TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,seed BLOB NOT NULL);
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS referrals(customer TEXT PRIMARY KEY REFERENCES customers(id) ON DELETE CASCADE,sponsor TEXT REFERENCES customers(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS reminders(customer TEXT PRIMARY KEY REFERENCES customers(id) ON DELETE CASCADE,
    expiry INTEGER NOT NULL, expired INTEGER NOT NULL, marked INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS diagnostics(node TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE, runtime TEXT, binary TEXT);
CREATE TABLE IF NOT EXISTS reality(node TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,sni TEXT,pub TEXT,sid TEXT);
CREATE TABLE IF NOT EXISTS viewers(login TEXT PRIMARY KEY,salt TEXT,password TEXT);
CREATE TABLE IF NOT EXISTS readonly_sessions(digest TEXT PRIMARY KEY REFERENCES sessions(digest) ON DELETE CASCADE,login TEXT REFERENCES viewers(login) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS invoices(id TEXT PRIMARY KEY,customer TEXT REFERENCES customers(id) ON DELETE SET NULL,name TEXT,amount INTEGER,created INTEGER,state TEXT);
CREATE TABLE IF NOT EXISTS admin(id INTEGER PRIMARY KEY CHECK(id=1), login TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(digest TEXT PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS plans(id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, days INTEGER NOT NULL, price INTEGER NOT NULL, description TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS customers(id TEXT PRIMARY KEY,name TEXT NOT NULL, email TEXT NOT NULL, plan TEXT REFERENCES plans(id), expires INTEGER NOT NULL, enabled INTEGER NOT NULL, secret TEXT UNIQUE NOT NULL, credential TEXT UNIQUE NOT NULL, note TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY,name TEXT NOT NULL,region TEXT NOT NULL,host TEXT NOT NULL,port INTEGER NOT NULL,enabled INTEGER NOT NULL,token_hash TEXT NOT NULL, heartbeat INTEGER DEFAULT 0,revision TEXT DEFAULT '',error TEXT DEFAULT '',UNIQUE(host,port));
CREATE TABLE IF NOT EXISTS ledger(id TEXT PRIMARY KEY,customer TEXT REFERENCES customers(id) ON DELETE SET NULL,customer_name TEXT NOT NULL,amount INTEGER NOT NULL,note TEXT NOT NULL,created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL, description TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS device_modes(customer TEXT PRIMARY KEY REFERENCES customers(id) ON DELETE CASCADE,slots INTEGER NOT NULL CHECK(slots BETWEEN 1 AND 32));
CREATE TABLE IF NOT EXISTS device_grants(customer TEXT PRIMARY KEY REFERENCES device_modes(customer) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,customer TEXT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,name TEXT,credential TEXT UNIQUE,secret TEXT UNIQUE,issued INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS device_protocols(device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 trojan TEXT UNIQUE NOT NULL,vmess TEXT UNIQUE NOT NULL,pq TEXT UNIQUE NOT NULL,ss2022 TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS device_extra(device TEXT PRIMARY KEY REFERENCES device_protocols(device) ON DELETE CASCADE,
 hy2 TEXT UNIQUE NOT NULL,tuic TEXT UNIQUE NOT NULL,tuic_password TEXT UNIQUE NOT NULL,anytls TEXT UNIQUE NOT NULL);
CREATE TRIGGER IF NOT EXISTS forget_device_keys AFTER UPDATE OF credential ON devices
 BEGIN DELETE FROM device_protocols WHERE device=OLD.id; END;
CREATE INDEX IF NOT EXISTS device_customer ON devices(customer);
CREATE TABLE IF NOT EXISTS hourly(hour INTEGER,node TEXT,customer TEXT,up INTEGER NOT NULL,down INTEGER NOT NULL,PRIMARY KEY(hour,node,customer)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS history_start(id INTEGER PRIMARY KEY CHECK(id=1),stamp INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS traffic(node TEXT NOT NULL,run TEXT NOT NULL,customer TEXT NOT NULL,up INTEGER NOT NULL,down INTEGER NOT NULL,PRIMARY KEY(node,run,customer));
"""
def now(): return int(time.time())
def uid(): return str(uuid.uuid4())
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def password_hash(password,salt): return hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),600000).hex()
def token(): return secrets.token_urlsafe(32)
def clean(v,n=120,required=True):
    if not isinstance(v,str): raise ValueError('Ожидается текст')
    v=v.strip()
    if (required and not v) or len(v)>n or any(ord(c)<32 and c not in '\n\t' for c in v): raise ValueError('Некорректное текстовое поле')
    return v
def integer(v,lo,hi):
    if type(v) is not int or not lo<=v<=hi: raise ValueError('Число вне допустимого диапазона')
    return v
def flag(v):
    if type(v) is not bool: raise ValueError('Ожидается переключатель')
    return int(v)
def host(v):
    v=clean(v,253).lower()
    if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?',v) or '..' in v or '.' not in v: raise ValueError('Укажите публичное DNS-имя для TLS')
    return v
DEVICE_WIRES=('tcp','vision','grpc','xhttp','trojan','vmess','pq','ss2022','hy2','tuic','anytls')
def issue_extra(c,device):
    c.execute('INSERT INTO device_extra VALUES(?,?,?,?,?)',(device,uid(),uid(),token(),uid()))

def issue_protocols(c,device):
    c.execute('INSERT INTO device_protocols VALUES(?,?,?,?,?)',(device,uid(),uid(),token(),token()))
    issue_extra(c,device)

def device_key(row,wire):
    return row[wire] if wire in ('trojan','vmess','pq','ss2022','hy2','tuic','anytls') else row['credential']

ELIGIBLE="""SELECT * FROM customers WHERE enabled=1 AND (quota=0 OR
    quota+COALESCE((SELECT baseline FROM cycles WHERE customer=customers.id),0)>
    (SELECT COALESCE(SUM(up+down),0) FROM traffic WHERE customer=customers.id)
    OR EXISTS(SELECT 1 FROM cycles WHERE customer=customers.id AND boundary<=?))"""
class Store:
    def __init__(self,path,lab_key=None):
        self.path=path
        self.lab_key=lab_key
        fresh=not Path(path).exists()
        if fresh and os.name=='posix':
            os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        if lab_key and not fresh:
            with self.db() as c:
                if not c.execute("SELECT 1 FROM sqlite_master WHERE name='commerce'").fetchone():raise billing.Fault(403,'Только новая тестовая БД')
                billing.bind(c,lab_key,False)
        with self.db() as c:
            c.executescript(SCHEMA+access.SCHEMA+billing.SCHEMA+mfa.SCHEMA)
            c.execute("BEGIN IMMEDIATE")
            billing.bind(c,lab_key,fresh)
            access.migrate(c)
            for d in c.execute('SELECT id FROM devices WHERE secret IS NOT NULL AND id NOT IN (SELECT device FROM device_protocols)').fetchall():
                issue_protocols(c,d[0])
            for d in c.execute('SELECT device FROM device_protocols WHERE device NOT IN (SELECT device FROM device_extra)').fetchall():
                issue_extra(c,d[0])
            c.execute('CREATE TABLE IF NOT EXISTS anytls_keys(customer TEXT PRIMARY KEY REFERENCES customers(id) ON DELETE CASCADE,credential TEXT UNIQUE NOT NULL)')
            for row in c.execute('SELECT id FROM customers WHERE id NOT IN (SELECT customer FROM anytls_keys)').fetchall():
                c.execute('INSERT INTO anytls_keys VALUES(?,?)',(row[0],uid()))
            c.execute('CREATE TABLE IF NOT EXISTS tuic_keys(customer TEXT PRIMARY KEY REFERENCES customers(id) ON DELETE CASCADE,identity TEXT UNIQUE NOT NULL,password TEXT UNIQUE NOT NULL)')
            for row in c.execute('SELECT id FROM customers WHERE id NOT IN (SELECT customer FROM tuic_keys)').fetchall():
                c.execute('INSERT INTO tuic_keys VALUES(?,?,?)',(row[0],uid(),token()))
            c.execute('CREATE TABLE IF NOT EXISTS hy_keys(customer TEXT PRIMARY KEY REFERENCES customers(id) ON DELETE CASCADE,credential TEXT UNIQUE NOT NULL)')
            for row in c.execute('SELECT id FROM customers WHERE id NOT IN (SELECT customer FROM hy_keys)').fetchall():
                c.execute('INSERT INTO hy_keys VALUES(?,?)',(row[0],uid()))
            c.execute('CREATE TABLE IF NOT EXISTS protocol_keys(customer TEXT PRIMARY KEY REFERENCES customers(id) ON DELETE CASCADE,trojan TEXT UNIQUE NOT NULL,vmess TEXT UNIQUE NOT NULL)')
            for row in c.execute('SELECT id FROM customers WHERE id NOT IN (SELECT customer FROM protocol_keys)').fetchall():
                self.keys(c,row[0])
            for table,column,kind in [('customers','team',"TEXT DEFAULT ''"),('customers','quota','INTEGER DEFAULT 0'),('nodes','scope',"TEXT DEFAULT ''"),('nodes','wire',"TEXT DEFAULT 'tcp'")]:
                if column not in [row[1] for row in c.execute(f"PRAGMA table_info({table})")]:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind} NOT NULL")
            c.execute("CREATE INDEX IF NOT EXISTS by_customer ON traffic(customer)")
            c.execute("""CREATE TABLE IF NOT EXISTS cycles(customer TEXT PRIMARY KEY REFERENCES customers(id) ON DELETE CASCADE,
                days INTEGER NOT NULL CHECK(days BETWEEN 1 AND 365),anchor INTEGER NOT NULL,boundary INTEGER NOT NULL,
                since INTEGER NOT NULL,baseline INTEGER NOT NULL)""")
            view=c.execute("SELECT sql FROM sqlite_master WHERE type='view' AND name='eligible'").fetchone()
            if not view or 'cycles' not in view[0]:
                c.execute('DROP VIEW IF EXISTS eligible')
                c.execute('CREATE VIEW eligible AS '+ELIGIBLE.replace('?', "CAST(strftime('%s','now') AS INTEGER)"))
            c.execute("INSERT OR IGNORE INTO settings VALUES('company','HramServers')")
            c.execute("INSERT OR IGNORE INTO settings VALUES('public_url','')")
    @contextmanager
    def db(self):
        c=sqlite3.connect(self.path,timeout=10)
        c.row_factory=sqlite3.Row
        c.execute('PRAGMA foreign_keys=ON')
        try:
            principal=access.current.get()
            if principal:
                c.execute("BEGIN IMMEDIATE")
                if principal!=access.resolve(c,principal.key,principal.role=='api'):raise access.Unauthorized()
            yield c
            c.commit()
        except:
            c.rollback();raise
        finally:c.close()
    def init(self,login,password):
        if len(password)<12:raise ValueError('Пароль: минимум 12 символов')
        salt=secrets.token_hex(16)
        with self.db() as c:
            c.execute('INSERT INTO admin VALUES(1,?,?,?)',(clean(login,64),salt,password_hash(password,salt)))
            self.audit(c,'Владелец создан',clean(login,64))
    def audit(self,c,a,d,actor=None):
        principal=access.current.get()
        actor=actor or (principal.actor if principal else 'local-cli')
        c.execute('INSERT INTO audit(action,description,created,actor) VALUES(?,?,?,?)',(a,d,now(),actor))
    def list(self,c,query,args=()):return [dict(x) for x in c.execute(query,args)]
    @staticmethod
    def total(c,cid):
        return c.execute('SELECT COALESCE(SUM(up+down),0) FROM traffic WHERE customer=?',(cid,)).fetchone()[0]

    def usage(self,c,cid,total,stamp):
        row=c.execute('SELECT * FROM cycles WHERE customer=?',(cid,)).fetchone()
        if not row:return dict(used=total,lifetime=total,cycle=None)
        span=row['days']*86400
        elapsed=stamp>=row['boundary']
        boundary=row['boundary']+((stamp-row['boundary'])//span+1)*span if elapsed else row['boundary']
        return dict(used=0 if elapsed else total-row['baseline'],lifetime=total,
                    cycle=dict(days=row['days'],anchor=row['anchor'],next=boundary,
                               since=boundary-span if elapsed else row['since']))

    def cycle(self,c,cid,b):
        op=b.get('op');stamp=now()
        if not c.execute('SELECT 1 FROM customers WHERE id=?',(cid,)).fetchone():raise ValueError('Клиент не найден')
        old=c.execute('SELECT * FROM cycles WHERE customer=?',(cid,)).fetchone()
        total=self.total(c,cid)
        if op=='lifetime' and set(b)=={'op'}:
            c.execute('DELETE FROM cycles WHERE customer=?',(cid,))
        else:
            if op=='set' and set(b)=={'op','days','anchor'}:
                days=integer(b['days'],1,365)
                anchor=integer(b['anchor'],0,stamp)
                if old and (days,anchor)==(old['days'],old['anchor']):
                    return self.usage(c,cid,total,stamp)
            elif op=='reset' and old and set(b)=={'op'}:
                days,anchor=old['days'],old['anchor']
            else:raise ValueError('Проверьте режим и период квоты')
            span=days*86400
            boundary=anchor+((stamp-anchor)//span+1)*span
            c.execute('INSERT OR REPLACE INTO cycles VALUES(?,?,?,?,?,?)',(cid,days,anchor,boundary,stamp,total))
        self.audit(c,{'set':'Период квоты','reset':'Сброс расхода','lifetime':'Накопительная квота'}[op],cid)
        return self.usage(c,cid,total,stamp)

    def report(self):
        with self.db() as c:
            if not c.in_transaction:c.execute("BEGIN")
            stamp=now()
            customers=self.list(c,'SELECT customers.id,customers.name,(SELECT sponsor FROM referrals WHERE customer=customers.id) AS sponsor,(SELECT COUNT(*) FROM referrals WHERE sponsor=customers.id) AS invites,team,quota,email,plan,expires,enabled,note,created,plans.name AS plan_name FROM customers LEFT JOIN plans ON plans.id=customers.plan ORDER BY customers.created DESC,customers.name')
            marks={r['customer']:r for r in c.execute('SELECT * FROM reminders')}
            for x in customers:
                mark=marks.get(x['id'])
                x['handled']=mark['marked'] if mark and mark['expiry']==x['expires'] and mark['expired']==int(x['expires']<=now()) else None
                x['status']='paused' if not x['enabled'] else 'expired' if x['expires']<=now() else 'active'
                usage=c.execute('SELECT COALESCE(SUM(up),0),COALESCE(SUM(down),0) FROM traffic WHERE customer=?',(x['id'],)).fetchone();x['up'],x['down']=usage
                x.update(self.usage(c,x['id'],sum(usage),stamp))
                if c.execute('SELECT 1 FROM device_modes WHERE customer=?',(x['id'],)).fetchone():x['individual']=True
                if x['status']=='active' and x['quota'] and x['used']>=x['quota']:x['status']='limited'
            nodes=self.list(c,'SELECT EXISTS(SELECT 1 FROM reality WHERE node=nodes.id) AS reality,id,name,region,scope,wire,host,port,enabled,heartbeat,revision,error FROM nodes ORDER BY name')
            for x in nodes:
                usage=c.execute('SELECT COALESCE(SUM(up),0),COALESCE(SUM(down),0) FROM traffic WHERE node=?',(x['id'],)).fetchone();x['up'],x['down']=usage
            for x in nodes:
                cfg=self.configuration(c,x,stamp)
                x['profile']=cfg.get('reality',{})
                x['expected']=cfg['revision']
                x['eligible']=len(cfg['users'])
                info=c.execute('SELECT runtime,binary FROM diagnostics WHERE node=?',(x['id'],)).fetchone()
                x['runtime'],x['binary']=info if info and x['heartbeat'] else ('unknown','')
                x['synced']=bool(x['heartbeat']>now()-90 and not x['error'] and x['revision']==x['expected'])
                x['status']='paused' if not x['enabled'] else 'online' if x['heartbeat']>now()-90 and not x['error'] else 'error' if x['heartbeat']>now()-90 else 'offline'
            return dict(invoices=self.list(c,"SELECT * FROM invoices ORDER BY created DESC"),customers=customers,nodes=nodes,plans=self.list(c,'SELECT * FROM plans ORDER BY price'),ledger=self.list(c,'SELECT * FROM ledger ORDER BY created DESC'),audit=self.list(c,'SELECT * FROM audit ORDER BY id DESC LIMIT 200'),settings={x['key']:x['value'] for x in c.execute('SELECT * FROM settings')},time=now())
    def device_list(self,c,cid,links=True):
        row=c.execute('SELECT slots FROM device_modes WHERE customer=?',(cid,)).fetchone()
        if not row:return dict(limit=0,devices=[])
        values=[]
        for d in c.execute('SELECT * FROM devices WHERE customer=? AND secret IS NOT NULL ORDER BY issued,id',(cid,)):
            x=dict(id=d['id'],name=d['name'],issued=d['issued'])
            if links:x.update(subscription='/s/'+d['secret'],portal='/portal/'+d['secret'])
            values.append(x)
        ready=c.execute("SELECT 1 FROM nodes n JOIN customers a ON a.id=? WHERE n.enabled=1 AND (n.scope='' OR n.scope=a.team) AND n.wire IN (?,?,?,?,?,?,?,?,?,?,?) AND (n.wire!='pq' OR EXISTS(SELECT 1 FROM pq_nodes WHERE node=n.id AND client IS NOT NULL)) LIMIT 1",(cid,*DEVICE_WIRES)).fetchone()
        granted=c.execute('SELECT 1 FROM device_grants WHERE customer=?',(cid,)).fetchone()
        return dict(limit=row[0],devices=values,compatible=bool(ready),self_service=bool(granted))

    def devices(self,c,cid,b,*,cabinet=False):
        if not c.execute('SELECT 1 FROM customers WHERE id=?',(cid,)).fetchone():raise billing.Fault(404,'Клиент не найден')
        state=self.device_list(c,cid)
        if b is None:return state
        op=b.get('op');slots=state['limit'];ident=None
        if cabinet:
            if not state.get('self_service'):raise billing.Forbidden()
            if op in ('rotate','revoke'):
                if b.get('confirm') is not True:raise ValueError('Подтвердите действие')
                b={k:v for k,v in b.items() if k!='confirm'}
            elif op not in ('issue','rename'):raise ValueError('Недоступное действие')
            if op in ('issue','rotate') and not state['compatible']:
                raise billing.Fault(409,'Нет подходящих узлов')
        if op in ('enable','disable'):
            if set(b)!=({'op','confirm','limit'} if op=='enable' else {'op','confirm'}) or b['confirm'] is not True:
                raise ValueError('Подтвердите смену доступа')
            if bool(slots)!=(op=='disable'):raise billing.Fault(409,'Режим уже изменён')
            if op=='enable':
                c.execute('INSERT INTO device_modes VALUES(?,?)',(cid,integer(b['limit'],1,32)))
            else:
                c.execute('DELETE FROM device_modes WHERE customer=?',(cid,))
                c.execute('UPDATE devices SET secret=NULL,credential=NULL,name=NULL WHERE customer=?',(cid,))
            # Existing secret-change triggers invalidate cabinet access and pending orders.
            c.execute('UPDATE customers SET credential=?,secret=? WHERE id=?',(uid(),token(),cid))
            self.keys(c,cid)
        elif not slots:raise billing.Fault(409,'Включите отдельные ключи')
        elif op=='self_service' and set(b)=={'op','allowed'} and type(b['allowed']) is bool:
            if b['allowed']:c.execute('INSERT OR IGNORE INTO device_grants VALUES(?)',(cid,))
            else:c.execute('DELETE FROM device_grants WHERE customer=?',(cid,))
            op+=' on' if b['allowed'] else ' off'
        elif cabinet and op=='rename' and set(b)=={'op','id','name'} and isinstance(b['id'],str):
            ident=b['id']
            if not c.execute('UPDATE devices SET name=? WHERE customer=? AND id=? AND secret IS NOT NULL',
                             (clean(b['name'],64),cid,ident)).rowcount:raise billing.Fault(409,'Ключ недоступен')
        elif op=='limit' and set(b)=={'op','limit'}:
            size=integer(b['limit'],1,32)
            if size<len(state['devices']):raise billing.Fault(409,'Сначала отзовите лишние ключи')
            c.execute('UPDATE device_modes SET slots=? WHERE customer=?',(size,cid))
        elif op=='issue' and set(b)=={'op','name'}:
            if len(state['devices'])>=slots:raise billing.Fault(409,'Все места заняты')
            ident=uid()
            c.execute('INSERT INTO devices VALUES(?,?,?,?,?,?)',(ident,cid,clean(b['name'],64),uid(),token(),now()))
        elif op in ('rotate','revoke') and set(b)=={'op','id'} and isinstance(b['id'],str):
            ident=b['id']
            if not any(x['id']==ident for x in state['devices']):raise billing.Fault(409,'Ключ недоступен')
            if op=='rotate':
                c.execute('UPDATE devices SET credential=?,secret=?,issued=? WHERE id=?',(uid(),token(),now(),ident))
            else:c.execute('UPDATE devices SET secret=NULL,credential=NULL,name=NULL WHERE id=?',(ident,))
        else:raise ValueError('Проверьте действие')
        if op in ('rotate','issue'):issue_protocols(c,ident)
        self.audit(c,'Устройства · '+op,cid+' '+(ident or ''),'customer/'+cid if cabinet else None)
        if cabinet:return dict(ok=True)
        if op in ('issue','rotate'):return next(x for x in self.device_list(c,cid)['devices'] if x['id']==ident)
        return dict(ok=True)

    def keys(self,c,key):
        c.execute('INSERT INTO anytls_keys VALUES(?,?) ON CONFLICT(customer) DO UPDATE SET credential=excluded.credential',(key,uid()))
        c.execute('INSERT INTO tuic_keys VALUES(?,?,?) ON CONFLICT(customer) DO UPDATE SET identity=excluded.identity,password=excluded.password',(key,uid(),token()))
        c.execute('INSERT INTO hy_keys VALUES(?,?) ON CONFLICT(customer) DO UPDATE SET credential=excluded.credential',(key,uid()))
        c.execute('INSERT OR REPLACE INTO protocol_keys VALUES(?,?,?)',(key,uid(),uid()))
    def profile(self,c,key,b):
        if 'wire' in b:
            if b['wire'] not in ('tcp','vision','grpc','xhttp','trojan','vmess','hy2','tuic','anytls','ss2022','pq'):raise ValueError('Недопустимый профиль')
            c.execute('UPDATE nodes SET wire=? WHERE id=?',(b['wire'],key))
        if 'scope' in b:c.execute('UPDATE nodes SET scope=? WHERE id=?',(clean(b['scope'],64,False),key))
        wire=c.execute('SELECT wire FROM nodes WHERE id=?',(key,)).fetchone()[0]
        real=b.get('transport')=='reality' if 'transport' in b else bool(c.execute('SELECT 1 FROM reality WHERE node=?',(key,)).fetchone())
        if wire=='pq':
            if real or b.get('transport','tls')!='tls':raise ValueError('PQ требует TCP/TLS')
            c.execute('INSERT OR IGNORE INTO pq_nodes(node,salt) VALUES(?,?)',(key,secrets.token_bytes(32)))
        if wire=='ss2022':
            if real or b.get('transport','aead')!='aead':raise ValueError('SS2022 требует AEAD без TLS')
            c.execute('DELETE FROM reality WHERE node=?',(key,))
            c.execute('INSERT OR IGNORE INTO ss_seeds VALUES(?,?)',(key,secrets.token_bytes(32)))
            return
        if (wire=='trojan' and not real) or (wire in ('vmess','hy2','tuic','anytls') and real):raise ValueError('Trojan требует REALITY, VMess, Hysteria2, TUIC и AnyTLS требуют TLS')
        if 'transport' not in b:return
        mode=b['transport']
        if mode=='tls':c.execute('DELETE FROM reality WHERE node=?',(key,))
        elif mode=='reality':
            sni=host(b.get('sni'))
            pub=clean(b.get('pub'),43)
            sid=clean(b.get('sid'),16)
            if not re.fullmatch('[A-Za-z0-9_-]{43}',pub) or not re.fullmatch('[a-f0-9]{16}',sid):raise ValueError('Проверьте публичный ключ и Short ID')
            c.execute('INSERT OR REPLACE INTO reality VALUES(?,?,?,?)',(key,sni,pub,sid))
        else:raise ValueError('Выберите TLS или REALITY')
    def change(self,entity,ident,b):
        with self.db() as c:
            table={'customers':'customers','nodes':'nodes','plans':'plans','ledger':'ledger'}.get(entity)
            if table is None:raise ValueError('Неизвестный раздел')
            if ident and not c.execute(f'SELECT id FROM {table} WHERE id=?',(ident,)).fetchone():raise ValueError('Запись не найдена')
            key=ident or uid()
            if entity=='plans':
                a=(clean(b.get('name')),integer(b.get('days'),1,3650),integer(b.get('price'),0,100000000),clean(b.get('description',''),500,False))
                if ident:c.execute('UPDATE plans SET name=?,days=?,price=?,description=? WHERE id=?',(*a,key))
                else:c.execute('INSERT INTO plans VALUES(?,?,?,?,?)',(key,*a))
            elif entity=='customers':
                plan=b.get('plan') or None
                if ident and 'plan' not in b:plan=c.execute('SELECT plan FROM customers WHERE id=?',(ident,)).fetchone()[0]
                if plan and not c.execute('SELECT id FROM plans WHERE id=?',(plan,)).fetchone():raise ValueError('Тариф не найден')
                a=(clean(b.get('name')),clean(b.get('email',''),200,False),plan,integer(b.get('expires'),0,4102444800),flag(b.get('enabled')),clean(b.get('note',''),1000,False))
                if ident:c.execute('UPDATE customers SET name=?,email=?,plan=?,expires=?,enabled=?,note=? WHERE id=?',(*a,key))
                else:c.execute('INSERT INTO customers(id,name,email,plan,expires,enabled,secret,credential,note,created) VALUES(?,?,?,?,?,?,?,?,?,?)',(key,*a[:5],token(),uid(),a[5],now()))
                if not ident:self.keys(c,key)
                if not ident and b.get('sponsor'):
                    sponsor=clean(b['sponsor'])
                    if sponsor==key or not c.execute("SELECT id FROM customers WHERE id=?",(sponsor,)).fetchone():raise ValueError('Неизвестный код приглашения')
                    c.execute('INSERT INTO referrals VALUES(?,?)',(key,sponsor))
                if 'team' in b:c.execute('UPDATE customers SET team=? WHERE id=?',(clean(b['team'],64,False),key))
                if 'quota' in b:c.execute('UPDATE customers SET quota=? WHERE id=?',(integer(b['quota'],0,10**15),key))
            elif entity=='nodes':
                a=(clean(b.get('name')),clean(b.get('region')),host(b.get('host')),integer(b.get('port'),1,65535),flag(b.get('enabled')))
                if ident and 'wire' in b and (b['wire']=='pq')!=(c.execute('SELECT wire FROM nodes WHERE id=?',(key,)).fetchone()[0]=='pq'):
                    raise ValueError('Для смены режима PQ создайте отдельный узел')
                if ident:c.execute('UPDATE nodes SET name=?,region=?,host=?,port=?,enabled=? WHERE id=?',(*a,key))
                else:
                    t=token()
                    c.execute('INSERT INTO nodes(id,name,region,host,port,enabled,token_hash) VALUES(?,?,?,?,?,?,?)',(key,*a,digest(t)))
                    self.profile(c,key,b)
                    self.audit(c,'Узел создан',a[0]);return dict(id=key,token=t)
                self.profile(c,key,b)
            elif entity=='ledger':
                if ident:raise ValueError('Запись журнала платежей неизменна')
                x=c.execute('SELECT name FROM customers WHERE id=?',(b.get('customer'),)).fetchone()
                if not x:raise ValueError('Выберите клиента')
                c.execute('INSERT INTO ledger VALUES(?,?,?,?,?,?)',(key,b['customer'],x['name'],integer(b.get('amount'),1,100000000),clean(b.get('note',''),400,False),now()))
                a=(x['name'],)
            self.audit(c,('Изменено' if ident else 'Создано')+' · '+{'customers':'клиент','nodes':'узел','plans':'тариф','ledger':'платёж'}[entity],a[0])
            return dict(id=key)
    def action(self,entity,ident,action,b):
        with self.db() as c:
            if entity=='customers':
                a=c.execute('SELECT * FROM customers WHERE id=?',(ident,)).fetchone()
                if not a:raise ValueError('Клиент не найден')
                if action=='renew':
                    days=integer(b.get('days'),1,3650)
                    c.execute('UPDATE customers SET expires=? WHERE id=?',(max(now(),a['expires'])+days*86400,ident))
                elif action=='toggle':c.execute('UPDATE customers SET enabled=1-enabled WHERE id=?',(ident,))
                elif action=='rotate':
                    c.execute('UPDATE customers SET secret=?,credential=? WHERE id=?',(token(),uid(),ident))
                    self.keys(c,ident)
                    for d in self.device_list(c,ident)['devices']:
                        c.execute('UPDATE devices SET secret=?,credential=?,issued=? WHERE id=?',(token(),uid(),now(),d['id']))
                        issue_protocols(c,d['id'])
                elif action=='delete':c.execute('DELETE FROM customers WHERE id=?',(ident,))
                else:raise ValueError('Неизвестная операция')
                self.audit(c,{'renew':'Продление','toggle':'Статус доступа','rotate':'Ключи заменены','delete':'Клиент удалён'}[action],a['name']);return {}
            if entity=='nodes':
                a=c.execute('SELECT * FROM nodes WHERE id=?',(ident,)).fetchone()
                if not a:raise ValueError('Узел не найден')
                if action=='rotate':
                    c.execute('UPDATE pq_nodes SET client=NULL,salt=? WHERE node=?',(secrets.token_bytes(32),ident))
                    c.execute('UPDATE ss_seeds SET seed=? WHERE node=?',(secrets.token_bytes(32),ident))
                    t=token();c.execute("UPDATE nodes SET token_hash=?,heartbeat=0,revision='',error='' WHERE id=?",(digest(t),ident));self.audit(c,'Токен узла заменён',a['name']);return dict(id=ident,token=t)
                if action=='toggle':
                    c.execute('UPDATE nodes SET enabled=1-enabled WHERE id=?',(ident,));self.audit(c,'Статус узла',a['name']);return {}
                if action=='delete':
                    if a['enabled'] or a['revision']:
                        raise ValueError('Сначала отключите узел и выведите агент из эксплуатации. Сохраните запись для контроля отзыва.')
                    c.execute('DELETE FROM nodes WHERE id=?',(ident,));self.audit(c,'Узел удалён',a['name']);return {}
            if entity=='plans' and action=='delete':
                a=c.execute('SELECT name FROM plans WHERE id=?',(ident,)).fetchone()
                if not a:raise ValueError('Тариф не найден')
                if c.execute('SELECT id FROM customers WHERE plan=? LIMIT 1',(ident,)).fetchone():raise ValueError('Тариф используется клиентами')
                c.execute('DELETE FROM plans WHERE id=?',(ident,));self.audit(c,'Тариф удалён',a['name']);return {}
            raise ValueError('Неизвестная операция')
    def invoice(self,b):
        with self.db() as c:
            if not c.in_transaction:c.execute('BEGIN IMMEDIATE')
            if 'id' in b:
                key=clean(b['id'])
                state=clean(b.get('state'))
                if state not in ('cancelled','test_paid'):raise ValueError('Недопустимый статус')
                if not c.execute("UPDATE invoices SET state=? WHERE id=? AND state='open'",(state,key)).rowcount:raise ValueError('Счёт закрыт')
            else:
                key=uid()
                state='open'
                a=c.execute('SELECT id,name FROM customers WHERE id=?',(clean(b.get('customer')),)).fetchone()
                if not a:raise ValueError('Клиент не найден')
                c.execute('INSERT INTO invoices VALUES(?,?,?,?,?,?)',(key,*a,integer(b.get('amount'),1,100000000),now(),state))
            self.audit(c,'Тестовый счёт / '+state,key)
            return dict(id=key,state=state)
    def batch(self,b):
        ids=b.get('ids')
        if not isinstance(ids,list) or not 1<=len(ids)<=300 or not all(isinstance(i,str) for i in ids) or len(set(ids))!=len(ids):raise ValueError('Выберите от 1 до 300 клиентов')
        op=b.get('op')
        with self.db() as c:
            if not c.in_transaction:c.execute('BEGIN IMMEDIATE')
            for key in ids:
                if op=='renew':sql='expires=max(expires,?)+?';args=(now(),integer(b.get('days'),1,3650)*86400)
                elif op=='team':sql='team=?';args=(clean(b.get('team'),64,False),)
                elif op in ('pause','resume'):sql='enabled=?';args=(op=='resume',)
                else:raise ValueError('Неизвестная операция')
                if not c.execute('UPDATE customers SET '+sql+' WHERE id=?',(*args,key)).rowcount:raise ValueError('Обновите список клиентов')
                self.audit(c,'Группа / '+op,key)
        return {'count':len(ids)}
    def subscription(self,secret):
        import client_formats as formats
        with self.db() as c:
            if not c.in_transaction:c.execute('BEGIN')
            stamp=now()
            device=c.execute('SELECT d.*,k.*,z.hy2,z.tuic,z.tuic_password,z.anytls FROM devices d JOIN device_modes m USING(customer) JOIN device_protocols k ON k.device=d.id JOIN device_extra z ON z.device=d.id WHERE secret=?',(secret,)).fetchone()
            if device:a=c.execute(ELIGIBLE+' AND id=?',(stamp,device['customer'])).fetchone()
            else:a=c.execute(ELIGIBLE+' AND secret=? AND id NOT IN (SELECT customer FROM device_modes)',(stamp,secret)).fetchone()
            if not a or not a['enabled'] or a['expires']<=now():return None
            keys=c.execute('SELECT * FROM protocol_keys WHERE customer=?',(a['id'],)).fetchone()
            links=[];targets=[]
            for n in c.execute('SELECT * FROM nodes WHERE enabled=1 AND (scope="" OR scope=?) ORDER BY name',(a['team'],)):
                if device and n['wire'] not in DEVICE_WIRES:continue
                credential=device_key(device,n['wire']) if device else a['credential']
                opts=dict(encryption='none',security='tls',sni=n['host'],type='tcp')
                profile=c.execute('SELECT sni,pub,sid FROM reality WHERE node=?',(n['id'],)).fetchone()
                if n['wire']=='pq':
                    pq=c.execute('SELECT * FROM pq_nodes WHERE node=?',(n['id'],)).fetchone()
                    if profile or not pq or not pq['client']:continue
                    credential=pq_id(pq,credential)
                    opts['encryption']='mlkem768x25519plus.native.1rtt.'+pq['client']
                if profile:opts.update(security='reality',sni=profile['sni'],pbk=profile['pub'],sid=profile['sid'],fp='chrome')
                if n['wire']=='vision':opts.update(flow='xtls-rprx-vision',fp='chrome')
                elif n['wire']=='grpc':opts.update(type='grpc',serviceName='hram',mode='gun',alpn='h2')
                elif n['wire']=='xhttp':opts.update(type='xhttp',path='/hram',mode='stream-one',alpn='h2')
                if n['wire']=='ss2022':opts['security']='aead'
                query=urllib.parse.urlencode(opts)
                targets.append(dict(id=n['id'],name=n['name'],host=n['host'],port=n['port'],wire=n['wire'],security=opts['security'],formats=[f for f in formats.FORMATS if formats.supports(f,n['wire'])]))
                if n['wire']=='ss2022':
                    seed=c.execute('SELECT seed FROM ss_seeds WHERE node=?',(n['id'],)).fetchone()[0]
                    pair=ss_key(seed,'server')+':'+ss_key(seed,'client:'+credential)
                    links.append(formats.share(n,pair,opts))
                    continue
                if n['wire']=='anytls':
                    password=credential if device else c.execute('SELECT credential FROM anytls_keys WHERE customer=?',(a['id'],)).fetchone()[0]
                    links.append(formats.share(n,password,opts))
                    continue
                if n['wire']=='tuic':
                    account=(credential,device['tuic_password']) if device else c.execute('SELECT identity,password FROM tuic_keys WHERE customer=?',(a['id'],)).fetchone()
                    links.append(formats.share(n,account,opts))
                    continue
                if n['wire']=='hy2':
                    password=credential if device else c.execute('SELECT credential FROM hy_keys WHERE customer=?',(a['id'],)).fetchone()[0]
                    links.append(formats.share(n,password,opts))
                    continue
                if n['wire'] in ('trojan','vmess'):
                    links.append(formats.share(n,credential if device else keys[n['wire']],opts))
                    continue
                links.append(f"vless://{credential}@{n['host']}:{n['port']}?{query}#{urllib.parse.quote(n['name'])}")
            used=c.execute("SELECT COALESCE(SUM(up+down),0) FROM traffic WHERE customer=?",(a['id'],)).fetchone()[0]
            if device and not links:return None
            return dict(name=a['name'],expires=a['expires'],links=links,targets=targets,quota=a['quota'],invite=a['id'],**self.usage(c,a['id'],used,stamp))
    def node_sync(self,ident,t,b=None):
        with self.db() as c:
            if b is not None and not c.in_transaction:c.execute('BEGIN IMMEDIATE')
            n=c.execute('SELECT * FROM nodes WHERE id=?',(ident,)).fetchone()
            if not n or not hmac.compare_digest(n['token_hash'],digest(t)):return None
            if b is not None:
                if n['wire']=='pq' and not b.get('error') and b.get('runtime') in ('idle','running'):
                    public=b.get('pq','')
                    if b.get('binary')!='26.12.31' or not re.fullmatch('[A-Za-z0-9_-]{1579}',public):raise ValueError('Invalid PQ report')
                    if not c.execute('UPDATE pq_nodes SET client=? WHERE node=? AND (client IS NULL OR client=?)',(public,ident,public)).rowcount:
                        raise ValueError('PQ key mismatch')
                c.execute('UPDATE nodes SET heartbeat=?,revision=?,error=? WHERE id=?',(now(),clean(b.get('revision',''),100,False),clean(b.get('error',''),400,False),ident))
                if n['revision']!=b.get('revision','') or n['error']!=b.get('error',''):
                    self.audit(c,'Синхронизация узла','Ошибка' if b.get('error') else 'Применена ревизия','node/'+ident)
                runtime=b.get('runtime','unknown')
                binary=clean(b.get('binary',''),40,False)
                if runtime not in ('unknown','running','idle','disabled','error') or (binary and not re.fullmatch(r'[0-9]+[.][0-9]+[.][0-9]+',binary)):raise ValueError('Неверный отчёт')
                c.execute('INSERT OR REPLACE INTO diagnostics VALUES(?,?,?)',(ident,runtime,binary))
                samples=b.get('traffic',[])
                if not isinstance(samples,list) or len(samples)>300:raise ValueError('Некорректная статистика')
                stamp=now()
                hour=stamp//3600*3600
                c.execute('DELETE FROM hourly WHERE hour<?',(stamp//86400*86400-89*86400,))
                for item in samples:
                    customer=str(uuid.UUID(item['customer'])); run=str(uuid.UUID(item['run']))
                    device=c.execute('SELECT customer FROM devices WHERE id=?',(customer,)).fetchone()
                    if device:
                        # Include the meter UUID even after revocation. Two keys may share one Xray run.
                        run+=':'+customer
                        customer=device['customer']
                    elif not c.execute('SELECT id FROM customers WHERE id=?',(customer,)).fetchone():continue
                    up=integer(item['up'],0,10**15);down=integer(item['down'],0,10**15)
                    # Snapshot before the first accepted sample of a new period.
                    due=c.execute('SELECT days,anchor FROM cycles WHERE customer=? AND boundary<=?',(customer,stamp)).fetchone()
                    if due:
                        span=due['days']*86400
                        start=stamp-(stamp-due['anchor'])%span
                        c.execute('UPDATE cycles SET baseline=?,since=?,boundary=? WHERE customer=?',
                                  (self.total(c,customer),start,start+span,customer))
                    old=c.execute('SELECT up,down FROM traffic WHERE node=? AND run=? AND customer=?',(ident,run,customer)).fetchone()
                    if old and up<=old[0] and down<=old[1] and (up,down)!=tuple(old):continue
                    du,dd=(max(0,up-old[0]),max(0,down-old[1])) if old else (up,down)
                    c.execute('INSERT OR IGNORE INTO history_start VALUES(1,?)',(stamp,))
                    c.execute("""INSERT INTO hourly VALUES(?,?,?,?,?) ON CONFLICT(hour,node,customer)
                                 DO UPDATE SET up=up+excluded.up,down=down+excluded.down
                                 WHERE excluded.up>0 OR excluded.down>0""",(hour,ident,customer,du,dd))
                    c.execute('INSERT INTO traffic VALUES(?,?,?,?,?) ON CONFLICT(node,run,customer) DO UPDATE SET up=MAX(up,excluded.up),down=MAX(down,excluded.down)',(ident,run,customer,up,down))
                return {}
            return self.configuration(c,n)
    def configuration(self,c,n,stamp=None):
        if stamp is None:stamp=now()
        users=self.list(c,'SELECT credential AS id,id AS customer,expires FROM ('+ELIGIBLE+') WHERE expires>? AND (?="" OR team=?) ORDER BY credential',(stamp,stamp,n["scope"],n["scope"])) if n['enabled'] else []
        if users and n['wire'] in ('trojan','vmess'):
            credentials={row['customer']:row[n['wire']] for row in c.execute('SELECT * FROM protocol_keys')}
            for u in users:u['id']=credentials[u['customer']]
        if users and n['wire']=='anytls':
            passwords=dict(c.execute('SELECT customer,credential FROM anytls_keys'))
            for u in users:u['id']=passwords[u['customer']]
        if users and n['wire']=='tuic':
            keys={row['customer']:row for row in c.execute('SELECT * FROM tuic_keys')}
            for u in users:
                key=keys[u['customer']]
                u.update(id=key['identity'],password=key['password'])
        if users and n['wire']=='hy2':
            keys=dict(c.execute('SELECT customer,credential FROM hy_keys'))
            for u in users:u['id']=keys[u['customer']]
        if users:
            modes={x[0] for x in c.execute('SELECT customer FROM device_modes')}
            if modes:
                allowed={u['customer']:u['expires'] for u in users if u['customer'] in modes}
                users=[u for u in users if u['customer'] not in modes]
                if allowed and n['wire'] in DEVICE_WIRES:
                    for d in c.execute('SELECT d.*,k.*,z.hy2,z.tuic,z.tuic_password,z.anytls FROM devices d JOIN device_protocols k ON k.device=d.id JOIN device_extra z ON z.device=d.id WHERE secret IS NOT NULL ORDER BY d.id'):
                        if d['customer'] in allowed:
                            users.append(dict(id=device_key(d,n['wire']),customer=d['id'],expires=allowed[d['customer']]))
                            if n['wire']=='tuic':users[-1]['password']=d['tuic_password']
        if users and n['wire']=='pq':
            pq=c.execute('SELECT salt FROM pq_nodes WHERE node=?',(n['id'],)).fetchone()
            for u in users:u['id']=pq_id(pq,u['id'])
        config=dict(port=n['port'],enabled=bool(n['enabled']),users=users)
        profile=c.execute("SELECT sni,pub,sid FROM reality WHERE node=?",(n['id'],)).fetchone()
        if profile:config['reality']=dict(profile)
        if n['wire']=='ss2022':
            seed=c.execute('SELECT seed FROM ss_seeds WHERE node=?',(n['id'],)).fetchone()[0]
            config['master']=ss_key(seed,'server')
            for u in users:u['id']=ss_key(seed,'client:'+u['id'])
        if n['wire']!='tcp':config['wire']=n['wire']
        config['revision']=digest(json.dumps(config,sort_keys=True));config['host']=n['host'];return config

def update_status():
    try:return json.loads(Path('/opt/hramservers/status.json').read_text())
    except (OSError,ValueError):return dict(channel='—',state='Служба обновлений не настроена',auto=False)
class HTTP(http.server.BaseHTTPRequestHandler):
    server_version='HramServers/'+VERSION
    def log_message(self,fmt,*args):pass # URL paths can contain credentials
    def respond(self,status,payload,kind='application/json',headers=None):
        if kind=='application/json':payload=json.dumps(payload,ensure_ascii=False).encode()
        elif isinstance(payload,str):payload=payload.encode()
        self.send_response(status);self.send_header('Content-Type',kind+'; charset=utf-8');self.send_header('Content-Length',str(len(payload)))
        self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for k,v in (headers or {}).items():self.send_header(k,v)
        self.end_headers();self.wfile.write(payload)
    def body(self):
        n=int(self.headers.get('Content-Length','0'))
        if not 0<n<=65536:raise ValueError('Неверный размер запроса')
        b=json.loads(self.rfile.read(n))
        if not isinstance(b,dict):raise ValueError('Ожидается объект JSON')
        return b
    def session(self,name='hram_session'):
        try:
            ck=http.cookies.SimpleCookie(self.headers.get('Cookie',''))
            return ck[name].value
        except (KeyError,http.cookies.CookieError):return ''
    def browser_post(self):
        if self.headers.get('X-Hram-Request')!='1':return False
        origin=self.headers.get('Origin')
        if origin:
            allowed=self.server.origin or ('http://'+self.headers.get('Host',''))
            if origin!=allowed:return False
        return True
    def dispatch(self,method):
        path=urllib.parse.urlsplit(self.path).path
        s=self.server.store
        if method=='GET' and path=='/join-ready':
            with s.db() as c:ready=c.execute('SELECT count(*) FROM admin').fetchone()[0]==1
            return self.respond(200,dict(service='hramservers',instance=self.server.instance,origin=self.server.origin,ready=ready))
        if not self.server.origin and (self.headers.get('X-Forwarded-Proto') or self.headers.get('Forwarded') or
            not re.fullmatch(r'(localhost|127\.0\.0\.1)(:[0-9]+)?',self.headers.get('Host',''),re.I)):
            return self.respond(403,{'error':'SSH only'})
        if path.startswith('/api/cabinet') or path=='/api/hooks/stripe-test':
            return billing.handle(self,path,method,s)
        if method=='GET' and path in ('/cabinet','/cabinet.js','/cabinet.css'):
            name='cabinet.html' if path=='/cabinet' else path[1:]
            return self.respond(200,(ROOT/'public'/name).read_bytes(),{'html':'text/html','js':'application/javascript','css':'text/css'}[name.split('.')[-1]])
        if method=='GET' and path=='/join.sh' and JOIN:
            return self.respond(200,JOIN,'application/octet-stream',{'Content-Disposition':'attachment; filename="join.sh"'})
        if method=='GET' and path in ('/source.zip','/LICENSE','/THIRD_PARTY.txt'):
            file=ROOT/path[1:]
            if path=='/source.zip':
                if file.is_file():data=file.read_bytes()
                else:
                    from release import source_zip
                    data=source_zip(ROOT)
                return self.respond(200,data,'application/zip',{'Content-Disposition':'attachment; filename="HramServers-'+VERSION+'-source.zip"'})
            return self.respond(200,file.read_bytes(),'text/plain')
        if method=='GET' and path=='/healthz':
            with s.db() as c:ok=c.execute('SELECT count(*) FROM admin').fetchone()[0]==1
            return self.respond(200 if ok else 503,dict(version=VERSION,ready=ok))
        if method=='GET' and re.fullmatch(r'/portal/[A-Za-z0-9_-]{43}',path):
            return self.respond(200,(ROOT/'public'/'portal.html').read_bytes(),'text/html')
        if method=='GET' and re.fullmatch(r'/api/subscription/[A-Za-z0-9_-]{43}',path):
            v=s.subscription(path.split('/')[-1]);return self.respond(200,v) if v is not None else self.respond(404,{'error':'Подписка недоступна'})
        if method=='GET' and path in ('/','/app.js','/qrcode.js','/portal.js','/style.css','/icon.svg'):
            f=ROOT/'public'/('index.html' if path=='/' else path[1:])
            kind={'html':'text/html','js':'application/javascript','css':'text/css','svg':'image/svg+xml'}[f.suffix[1:]]
            return self.respond(200,f.read_bytes(),kind)
        if method=='GET' and path.startswith('/s/'):
            import client_formats as formats
            match=re.fullmatch(r'/s/([A-Za-z0-9_-]{43})(?:/(xray|sing-box|mihomo)(?:/([a-f0-9-]{36}))?)?',path)
            if not match:return self.respond(404,'Подписка недоступна','text/plain')
            secret,fmt,node=match.groups()
            data=s.subscription(secret)
            if data and fmt:
                cfg=formats.generate(data,fmt,node)
                if not cfg:return self.respond(404,'Подписка недоступна','text/plain')
                ext='yaml' if fmt=='mihomo' else 'json'
                return self.respond(200,cfg,headers={'Content-Disposition':f'attachment; filename="hram-{fmt}.{ext}"','Subscription-Userinfo':f"expire={data['expires']}"})
            if data is None:return self.respond(404,'Подписка недоступна','text/plain')
            return self.respond(200,base64.b64encode('\n'.join(data['links']).encode()),'text/plain',{'Subscription-Userinfo':f"expire={data['expires']}"})
        n=re.fullmatch(r'/api/node/([a-f0-9-]+)/(config|report)',path)
        if n and ((method=='GET' and n[2]=='config') or (method=='POST' and n[2]=='report')):
            t=self.headers.get('Authorization','').removeprefix('Bearer ')
            v=s.node_sync(n[1],t,self.body() if method=='POST' else None)
            if v and n[2]=='config' and v.get('wire')=='pq' and self.headers.get('X-Hram-PQ')!='1':
                return self.respond(403,{'error':'Нужен агент RC.21'})
            if v and n[2]=='config' and v.get('wire')=='ss2022' and self.headers.get('X-Hram-SS2022')!='1':
                return self.respond(403,{'error':'Нужен агент RC.18 с SS2022'})
            if v and n[2]=='config' and v.get('wire')=='anytls' and self.headers.get('X-Hram-AnyTLS')!='1':
                return self.respond(403,{'error':'Нужен агент RC.16 с AnyTLS'})
            if v and n[2]=='config' and v.get('wire')=='tuic' and self.headers.get('X-Hram-TUIC')!='5':
                return self.respond(403,{'error':'Нужен агент RC.15 с TUIC v5'})
            if v and n[2]=='config' and v.get('wire')=='hy2' and self.headers.get('X-Hram-Hysteria')!='2':
                return self.respond(403,{'error':'Нужен агент RC.14 с Hysteria2'})
            if v and n[2]=='config' and v.get('wire') in ('trojan','vmess') and self.headers.get('X-Hram-Protocols')!='1':
                return self.respond(403,{'error':'Обновите агент узла до RC.13 или новее'})
            if v and n[2]=='config' and 'wire' in v and self.headers.get('X-Hram-Profiles')!='1':
                return self.respond(403,{'error':'Обновите агент узла до RC.11 или новее'})
            return self.respond(200,v) if v is not None else self.respond(401,{'error':'Узел не авторизован'})
        header=self.headers.get('Authorization')
        if header is not None and not re.fullmatch('Bearer hsk_[a-zA-Z0-9_-]{43}',header):raise access.Unauthorized()
        if method=='POST' and header is None and not self.browser_post():raise access.Forbidden()
        if method=='POST' and path=='/api/login/mfa':
            if header:raise access.Forbidden()
            b=self.body();t=token()
            with s.db() as c:
                c.execute('BEGIN IMMEDIATE')
                status,result=mfa.finish(c,b,self.server.instance,self.session('hram_pre'),t,s.audit)
            if status!=200:return self.respond(status,result)
            return self.signed_in(t)
        if method=='POST' and path=='/api/login':
            if header:raise access.Forbidden()
            b=self.body()
            ip=self.client_address[0];stamp=time.monotonic()
            with self.server.login_lock:
                attempts=[x for x in self.server.attempts.get(ip,[]) if stamp-x<60]
                if len(attempts)>=10:return self.respond(429,{'error':'Повторите через минуту'})
                attempts.append(stamp);self.server.attempts[ip]=attempts
            with s.db() as c:a=access.account(c,b.get('login'))
            password=clean(b.get('password',''),256,False)
            valid=hmac.compare_digest(password_hash(password,a['salt'] if a else '00'*16),a['password'] if a else '0'*64)
            if not a or not valid:return self.respond(401,{'error':'Неверные данные входа'})
            t=token()
            with s.db() as c:
                c.execute('BEGIN IMMEDIATE')
                if access.account(c,a['login'])!=a:raise access.Unauthorized()
                binding=token()
                pending=mfa.challenge(c,a,self.server.instance,binding)
                if not pending:
                    access.issue_session(c,a,t)
                    s.audit(c,'Вход','Веб-сессия',a['role']+'/'+a['login']+' #'+a['uid'])
            if pending:
                if pending[0]!=202:return self.respond(*pending)
                return self.respond(*pending,headers={'Set-Cookie':'hram_pre='+binding+'; HttpOnly; SameSite=Strict; Path=/api/login/mfa; Max-Age=120'+('; Secure' if self.server.origin else '')})
            return self.signed_in(t)
        raw=header[7:] if header else self.session()
        if not raw:raise access.Unauthorized()
        with s.db() as c:p=access.resolve(c,digest(raw),bool(header),refresh=path not in ('/api/state','/api/session'))
        marker=access.current.set(p)
        try:return self.protected(method,path,s,p)
        finally:access.current.reset(marker)
    def signed_in(self,t):
        return self.respond(200,{'ok':True},headers={'Set-Cookie':'hram_session='+t+'; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200'+('; Secure' if self.server.origin else '')})
    def protected(self,method,path,s,p):
        if path=='/api/mfa' and method in ('GET','POST'):
            if p.role=='api':raise access.Forbidden()
            body=self.body() if method=='POST' else None
            with s.db() as c:result=mfa.manage(c,p,body,s.audit,password_hash)
            return self.respond(*result)
        if method=='GET' and path=='/api/openapi.json':
            return self.respond(200,access.openapi(p,VERSION))
        if (path=='/api/session' and method=='GET') or (path=='/api/activity' and method=='POST'):
            if p.role=='api':raise access.Forbidden()
            if method=='POST':self.body()
            return self.respond(200,{'role':p.role})
        if method=='POST' and path=='/api/billing':
            access.only_owner(p)
            body=self.body()
            with s.db() as c:result=billing.admin(s,c,p,body)
            return self.respond(200,result)
        if path=='/api/access':
            access.only_owner(p)
            body=self.body() if method=='POST' else None
            with s.db() as c:
                result=access.directory(c,p) if method=='GET' else access.manage(c,p,body,s.audit,password_hash)
            return self.respond(200,result)
        if method=='GET' and path=='/api/state':
            data=access.restrict(p,s.report())
            billing.admin_state(s,p,data)
            if 'nodes.read' in p.scopes or p.owner:data['panel_origin']=self.server.origin
            if JOIN and 'nodes.secret' in p.scopes:data['join_sha']=hashlib.sha256(JOIN).hexdigest()
            if p.owner:
                with s.db() as c:data['access']=access.directory(c,p)
                data['updates']=update_status()
            return self.respond(200,dict(data,version=VERSION))
        if method=='GET' and path in ('/api/history','/api/export/history'):
            access.guard(p,'stats.read')
            if not p.scopes.intersection({'customers.read','nodes.read'}):raise access.Forbidden()
            if path=='/api/export/history':access.guard(p,'export')
            pairs=urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query,keep_blank_values=True,strict_parsing=True,max_num_fields=3)
            args=dict(pairs)
            period=args.pop('period',None)
            if len(pairs)!=len(args)+1 or period not in ('24h','7d','30d','90d') or set(args)-{'customer','node'}:
                raise ValueError('Выберите период 24h, 7d, 30d или 90d')
            step=3600 if period=='24h' else 86400
            end=now()
            start=end//step*step-(int(period[:-1])-1)*step
            sql='SELECT hour/?*? AS time,sum(up) AS up,sum(down) AS down FROM hourly WHERE hour BETWEEN ? AND ?'
            params=[step,step,start,end]
            for field,value in args.items():
                access.guard(p,field+'s.read')
                if str(uuid.UUID(value))!=value:raise ValueError('Некорректный ID')
                sql+=' AND '+field+'=?'
                params.append(value)
            with s.db() as c:
                rows=[dict(x) for x in c.execute(sql+' GROUP BY 1 ORDER BY 1',params)]
                first=c.execute('SELECT stamp FROM history_start').fetchone()
            result=dict(start=start,end=end,step=step,first=first[0] if first else None,rows=rows,
                        up=sum(x['up'] for x in rows),down=sum(x['down'] for x in rows))
            return self.respond(200,result)
        section=re.fullmatch('/api/(export/)?(customers|nodes|plans|finance|stats|queue)',path)
        if method=='GET' and section:
            name=section[2]
            access.guard(p,('customers' if name=='queue' else name)+'.read')
            if section[1]:access.guard(p,'export')
            data=access.restrict(p,s.report())
            if name=='finance':result={key:data[key] for key in ('ledger','invoices')}
            elif name=='stats':
                result={key:[{k:row[k] for k in ('id','up','down')} for row in data[key]] for key in ('customers','nodes')}
            elif name=='queue':
                result=sorted([dict(id=x['id'],name=x['name'],expires=x['expires'],handled=x['handled']) for x in data['customers'] if x['enabled'] and x['expires']<=now()+7*86400],key=lambda x:x['expires'])
            else:result=data[name]
            if section[1]:
                if name=='nodes':
                    for row in result:
                        for field in ('profile','revision','expected','error'):row.pop(field,None)
                with s.db() as c:s.audit(c,'Экспорт JSON',name)
                return self.respond(200,result,headers={'Content-Disposition':'attachment; filename="grid-'+name+'.json"'})
            return self.respond(200,result)
        if method=='POST' and path=='/api/logout':
            if p.role=='api':raise access.Forbidden()
            with s.db() as c:
                c.execute('DELETE FROM web_sessions WHERE id=?',(p.id,))
                s.audit(c,'Выход','Веб-сессия')
            return self.respond(200,{},headers={'Set-Cookie':'hram_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'+('; Secure' if self.server.origin else '')})
        if method=='POST' and path=='/api/invoices':
            access.guard(p,'finance.write')
            return self.respond(200,s.invoice(self.body()))
        if method in ('GET','POST') and re.fullmatch(r'/api/customers/[a-f0-9-]+/devices',path):
            access.guard(p,'customers.secret')
            if method=='POST':access.guard(p,'customers.write')
            body=self.body() if method=='POST' else None
            cid=path.split('/')[3]
            with s.db() as c:
                result=s.devices(c,cid,body)
                if body is None:
                    result['origin']=c.execute("SELECT value FROM settings WHERE key='public_url'").fetchone()[0] or self.server.origin
                    s.audit(c,'Выданы ссылки устройств',cid)
            return self.respond(200,result)
        if method=='GET' and re.fullmatch(r'/api/customers/[a-f0-9-]+/subscription',path):
            access.guard(p,'customers.secret')
            with s.db() as c:
                if c.execute('SELECT 1 FROM device_modes WHERE customer=?',(path.split('/')[3],)).fetchone():
                    raise billing.Fault(409,'Выберите ключ устройства')
                a=c.execute('SELECT secret FROM customers WHERE id=?',(path.split('/')[3],)).fetchone()
                if not a:return self.respond(404,{'error':'Клиент не найден'})
                s.audit(c,'Выдана ссылка',path.split('/')[3])
                url=c.execute("SELECT value FROM settings WHERE key='public_url'").fetchone()[0] or self.server.origin or ('http://127.0.0.1:'+str(self.server.server_address[1]))
                return self.respond(200,{'url':url+'/s/'+a['secret'],'portal':url+'/portal/'+a['secret']})
        if method=='POST' and re.fullmatch(r'/api/customers/[a-f0-9-]+/cycle',path):
            access.guard(p,'customers.write','stats.read')
            body=self.body()
            with s.db() as c:result=s.cycle(c,path.split('/')[3],body)
            return self.respond(200,result)
        if method=='POST' and path=='/api/reminders':
            access.guard(p,'customers.write')
            b=self.body()
            key=clean(b.get('id'),64)
            done=flag(b.get('done'))
            with s.db() as c:
                row=c.execute('SELECT * FROM customers WHERE id=? AND enabled=1',(key,)).fetchone()
                stamp=now()
                if not row or row['expires']>stamp+7*86400 or b.get('expires')!=row['expires'] or flag(b.get('expired'))!=int(row['expires']<=stamp):
                    return self.respond(409,{'error':'Срок изменился. Обновите очередь.'})
                if done:
                    c.execute('INSERT OR REPLACE INTO reminders VALUES(?,?,?,?)',(key,row['expires'],int(row['expires']<=stamp),stamp))
                else:c.execute('DELETE FROM reminders WHERE customer=?',(key,))
                s.audit(c,'Напоминание обработано' if done else 'Возврат в очередь',key)
            return self.respond(200,{})
        if method=='POST' and path=='/api/batch':
            access.guard(p,'customers.write')
            return self.respond(200,s.batch(self.body()))
        if method=='POST' and path=='/api/settings':
            access.only_owner(p)
            b=self.body();name=clean(b.get('company'),60);url=clean(b.get('public_url',''),250,False).rstrip('/')
            if url and not re.fullmatch(r'https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?',url):raise ValueError('Публичный адрес должен быть HTTPS')
            with s.db() as c:
                c.execute("UPDATE settings SET value=? WHERE key='company'",(name,));c.execute("UPDATE settings SET value=? WHERE key='public_url'",(url,));s.audit(c,'Настройки изменены','Рабочая область')
            return self.respond(200,{})
        m=re.fullmatch(r'/api/(customers|nodes|plans|ledger)(?:/([a-f0-9-]+))?(?:/([a-z]+))?',path)
        if method=='POST' and m:
            area='finance' if m[1]=='ledger' else m[1]
            access.guard(p,area+'.write')
            if area=='nodes' and m[3] not in ('toggle','delete'):access.guard(p,'nodes.secret')
            if area=='customers' and m[3]=='rotate':access.guard(p,'customers.secret')
            b=self.body()
            if area=='customers' and 'plan' in b:access.guard(p,'plans.read')
            return self.respond(200,s.action(m[1],m[2],m[3],b) if m[3] else s.change(m[1],m[2],b))
        return self.respond(404,{'error':'Не найдено'})
    def handle_method(self,method):
        try:self.dispatch(method)
        except billing.Fault as e:self.respond(e.status,{'error':e.text})
        except access.Forbidden:self.respond(403,{'error':'Недостаточно прав'})
        except access.Unauthorized:self.respond(401,{'error':'Войдите в систему'})
        except (TypeError,KeyError,json.JSONDecodeError):self.respond(400,{'error':'Проверьте значения полей'})
        except ValueError as e:self.respond(400,{'error':str(e)[:200] or 'Проверьте значения полей'})
        except sqlite3.IntegrityError:self.respond(409,{'error':'Дубликат или запись используется'})
        except (BrokenPipeError,ConnectionResetError):pass
    def do_GET(self):self.handle_method('GET')
    def do_POST(self):self.handle_method('POST')
def serve(store,port=4183,origin=''):
    import threading
    if store.lab_key and origin:raise ValueError('Тестовый адаптер только для локального стенда')
    class Panel(http.server.ThreadingHTTPServer):
        last_tick=0
        def service_actions(self):
            if time.monotonic()-self.last_tick>=60:
                self.last_tick=time.monotonic()
                try:billing.tick(self.store)
                except sqlite3.Error:print('Reminder cycle failed',flush=True)
    srv=Panel(('127.0.0.1',port),HTTP)
    srv.store=store;srv.origin=origin;srv.instance=secrets.token_hex(16);srv.attempts={};srv.login_lock=threading.Lock()
    return srv
def main():
    import getpass
    p=argparse.ArgumentParser(description='HramServers')
    p.add_argument('--db',default=str(ROOT/'hram.sqlite3'));p.add_argument('--port',type=int,default=4183);p.add_argument('--origin',default='')
    p.add_argument('--init',action='store_true');p.add_argument('--login',default='admin')
    p.add_argument('--billing-lab-key')
    a=p.parse_args()
    try:s=Store(a.db,billing.read_key(a.billing_lab_key) if a.billing_lab_key else None)
    except billing.Fault as e:raise SystemExit(e.text)
    if a.init:
        password=getpass.getpass('Новый пароль: ')
        if password!=password.strip() or len(password)>256 or password!=getpass.getpass('Повторите пароль: '):raise SystemExit('Пароли не совпадают или содержат пробелы по краям')
        s.init(a.login,password);return
    srv=serve(s,a.port,a.origin)
    print(f'HramServers on http://127.0.0.1:{a.port}',flush=True);srv.serve_forever()
if __name__=='__main__':main()


