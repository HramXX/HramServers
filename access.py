"""Authorization and redaction shared by browser and API requests."""
import contextvars,json,re,secrets,hashlib,time,uuid
from dataclasses import dataclass

SCHEMA="""
CREATE TABLE IF NOT EXISTS staff(login TEXT PRIMARY KEY REFERENCES viewers(login) ON DELETE CASCADE,
  uid TEXT NOT NULL UNIQUE,role TEXT NOT NULL,scopes TEXT NOT NULL,enabled INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS web_sessions(id TEXT PRIMARY KEY, digest TEXT NOT NULL UNIQUE,
  login TEXT NOT NULL,subject TEXT NOT NULL,created INTEGER NOT NULL,seen INTEGER NOT NULL,expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS user_sessions ON web_sessions(login);
CREATE TABLE IF NOT EXISTS api_keys(id TEXT PRIMARY KEY,label TEXT NOT NULL,digest TEXT NOT NULL UNIQUE,
  scopes TEXT NOT NULL,created INTEGER NOT NULL,expires INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);
"""
AREAS=('customers','nodes','plans','finance')
READ={k+'.read' for k in AREAS}
ALL=READ|{k+'.write' for k in AREAS}|{'stats.read','customers.secret','nodes.secret','export'}
ROLES={'admin':ALL,'operator':READ|{'customers.write','stats.read','export'},
       'observer':READ|{'stats.read','export'}}
LEGACY={'customers.read','nodes.read','plans.read'}
current=contextvars.ContextVar('principal',default=None)
def digest(t):return hashlib.sha256(t.encode()).hexdigest()
def uid():return str(uuid.uuid4())
def now():return int(time.time())
class Forbidden(Exception):pass
class Unauthorized(Exception):pass

@dataclass(frozen=True)
class Principal:
    login:str
    role:str
    scopes:frozenset
    id:str
    subject:str
    key:str
    @property
    def owner(self):return self.role=='owner'
    @property
    def actor(self):return self.role+'/'+self.login+' #'+self.subject

def migrate(c):
    if 'actor' not in {x[1] for x in c.execute('PRAGMA table_info(audit)')}:
        c.execute("ALTER TABLE audit ADD COLUMN actor TEXT NOT NULL DEFAULT 'legacy'")
        c.execute('DELETE FROM sessions')
    for row in c.execute('SELECT login FROM viewers WHERE login NOT IN (SELECT login FROM staff)').fetchall():
        c.execute('INSERT INTO staff VALUES(?,?,?,?,1)',(row[0],uid(),'observer',json.dumps(sorted(LEGACY))))

def validate_scopes(items,allowed):
    if not isinstance(items,list) or not items or not all(isinstance(x,str) and x in allowed for x in items):
        raise ValueError('Выберите разрешённые права для этой роли')
    granted=set(items)
    for area in AREAS:
        if any(x in granted for x in (area+'.write',area+'.secret')) and area+'.read' not in granted:
            raise ValueError('Сначала разрешите чтение раздела')
    if 'customers.secret' in granted and 'stats.read' not in granted:raise ValueError('Ссылки дают доступ к трафику портала. Разрешите статистику')
    if 'nodes.secret' in granted and not {'nodes.write','customers.secret'}<=granted:raise ValueError('Агент получает ключи клиентов. Нужны права изменения узлов и ключей клиентов')
    if not READ.intersection(granted):raise ValueError('Выберите хотя бы один раздел')
    return json.dumps(sorted(granted))

def account(c,login):
    if not isinstance(login,str):return
    a=c.execute("SELECT login,salt,password FROM admin WHERE login=?",(login,)).fetchone()
    if a:return dict(a,role='owner',uid='owner',scopes=ALL)
    a=c.execute('SELECT v.login,v.password,v.salt,s.uid,s.role,s.scopes FROM viewers v JOIN staff s ON v.login=s.login WHERE v.login=? AND s.enabled=1',(login,)).fetchone()
    if a:return dict(a,scopes=set(json.loads(a['scopes']))&ROLES[a['role']])

def issue_session(c,account,t):
    ts=now()
    c.execute('DELETE FROM web_sessions WHERE expires<=? OR seen<=?',(ts,ts-1800))
    c.execute('DELETE FROM web_sessions WHERE id IN (SELECT id FROM web_sessions WHERE subject=? ORDER BY rowid DESC LIMIT -1 OFFSET 2)',(account['uid'],))
    c.execute('INSERT INTO web_sessions VALUES(?,?,?,?,?,?,?)',(uid(),digest(t),account['login'],account['uid'],ts,ts,ts+43200))

def resolve(c,key,bearer,refresh=False):
    ts=now()
    if bearer:
        a=c.execute('SELECT id,label,scopes FROM api_keys WHERE digest=? AND revoked=0 AND expires>?',(key,ts)).fetchone()
        if not a:raise Unauthorized()
        return Principal(a['label'],'api',frozenset(json.loads(a['scopes']))&ALL,a['id'],a['id'],key)
    row=c.execute('SELECT * FROM web_sessions WHERE digest=? AND expires>? AND seen>?',(key,ts,ts-1800)).fetchone()
    if not row:raise Unauthorized()
    a=account(c,row['login'])
    if not a or row['subject']!=a['uid']:raise Unauthorized()
    if refresh and ts-row['seen']>=60:c.execute('UPDATE web_sessions SET seen=? WHERE digest=?',(ts,key))
    return Principal(a['login'],a['role'],frozenset(a['scopes']),row['id'],a['uid'],key)

def guard(p,*scopes):
    if not set(scopes)<=p.scopes:raise Forbidden()
def only_owner(p):
    if not p.owner:raise Forbidden()

def restrict(p,data):
    for area,keys in [('customers',['customers']),('nodes',['nodes']),('plans',['plans']),('finance',['ledger','invoices'])]:
        if area+'.read' not in p.scopes:
            for key in keys:data[key]=[]
    if not p.owner:
        data['audit']=[]
        data['settings']={'company':data['settings']['company']}
    for x in data['customers']:
        if 'plans.read' not in p.scopes:
            x.pop('plan',None);x.pop('plan_name',None)
        if 'stats.read' not in p.scopes:
            for k in ('up','down','invites'):x.pop(k,None)
    for x in data['nodes']:
        if 'stats.read' not in p.scopes:
            for k in ('up','down','eligible'):x.pop(k,None)
        if 'nodes.secret' not in p.scopes:
            for k in ('profile','revision','expected','error'):x.pop(k,None)
    data['viewer']=p.role=='observer'
    data['me']=dict(login=p.login,role=p.role,scopes=sorted(p.scopes),session=p.id)
    return data

def directory(c,p):
    only_owner(p)
    def rows(sql,args=()):return [dict(x) for x in c.execute(sql,args)]
    staff=rows('SELECT login,uid,role,scopes,enabled FROM staff ORDER BY login')
    keys=rows('SELECT id,label,scopes,created,expires,revoked FROM api_keys ORDER BY created DESC')
    for row in staff+keys:row['scopes']=json.loads(row['scopes'])
    return dict(staff=staff,keys=keys,roles={k:sorted(v) for k,v in ROLES.items()},
        sessions=rows('SELECT id,login,created,seen,expires FROM web_sessions WHERE expires>? AND seen>? ORDER BY seen DESC',(now(),now()-1800)))

def manage(c,p,b,audit,password_hash):
    only_owner(p)
    op=b.get('op');ident=b.get('id')
    if not isinstance(op,str):raise ValueError('Операция обязательна')
    if op in ('add','edit','remove','disable','enable','signout'):
        if op=='add':
            login=b.get('login')
            if not isinstance(login,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{3,64}',login):raise ValueError('Логин должен содержать 3–64 символа')
            if login.casefold()==p.login.casefold():raise Forbidden()
            if c.execute('SELECT login FROM viewers WHERE lower(login)=lower(?)',(login,)).fetchone():raise ValueError('Логин занят')
            ident=uid()
        else:
            if ident in ('owner',p.subject):raise Forbidden()
            old=c.execute('SELECT * FROM staff WHERE uid=?',(ident,)).fetchone()
            if not old:raise ValueError('Сотрудник не найден')
            login=old['login']
        if op in ('add','edit'):
            role=b.get('role')
            if role not in ROLES:raise Forbidden()
            scopes=validate_scopes(b.get('scopes'),ROLES[role])
            password=b.get('password','')
            if op=='add' or password:
                if not isinstance(password,str) or not 14<=len(password)<=256 or password!=password.strip() or not password.isprintable():
                    raise ValueError('Пароль от 14 до 256 символов, без пробелов с краёв')
                salt=secrets.token_hex(16)
                pwd=password_hash(password,salt)
                if op=='add':c.execute('INSERT INTO viewers VALUES(?,?,?)',(login,salt,pwd))
                else:c.execute('UPDATE viewers SET salt=?,password=? WHERE login=?',(salt,pwd,login))
            if op=='add':c.execute('INSERT INTO staff VALUES(?,?,?,?,1)',(login,ident,role,scopes))
            else:c.execute('UPDATE staff SET role=?,scopes=? WHERE uid=?',(role,scopes,ident))
        elif op=='remove':c.execute('DELETE FROM viewers WHERE login=?',(login,))
        elif op in ('disable','enable'):c.execute('UPDATE staff SET enabled=? WHERE uid=?',(int(op=='enable'),ident))
        c.execute('DELETE FROM web_sessions WHERE subject=?',(ident,))
        audit(c,'Сотрудник · '+op,login+' #'+ident)
        return dict(id=ident)
    if op=='revoke_session':
        row=c.execute('SELECT login FROM web_sessions WHERE id=?',(ident,)).fetchone()
        if not row:raise ValueError('Сессия уже завершена')
        c.execute('DELETE FROM web_sessions WHERE id=?',(ident,))
        audit(c,'Сессия завершена',row['login']+' #'+ident)
        return {}
    if op in ('issue','rotate','revoke'):
        if op=='issue':
            label=b.get('label')
            if not isinstance(label,str) or not re.fullmatch(r'[\w .-]{2,60}',label) or not label.strip():raise ValueError('Проверьте название')
            days=b.get('days')
            if type(days)!=int or not 1<=days<=90:raise ValueError('Срок 1–90 дней')
            scopes=validate_scopes(b.get('scopes'),ALL)
            ident=uid()
            raw='hsk_'+secrets.token_urlsafe(32)
            c.execute('INSERT INTO api_keys VALUES(?,?,?,?,?,?,0)',(ident,label,digest(raw),scopes,now(),now()+days*86400))
        else:
            row=c.execute('SELECT * FROM api_keys WHERE id=? AND revoked=0',(ident,)).fetchone()
            if not row:raise ValueError('Токен не найден или уже отозван')
            label=row['label']
            if op=='rotate':
                if row['expires']<=now():raise ValueError('Срок токена истёк')
                raw='hsk_'+secrets.token_urlsafe(32)
                c.execute('UPDATE api_keys SET digest=? WHERE id=?',(digest(raw),ident))
            else:c.execute('UPDATE api_keys SET revoked=? WHERE id=?',(now(),ident))
        audit(c,'API · '+op,label+' #'+ident)
        return dict(id=ident,token=raw) if op!='revoke' else {}
    raise ValueError('Неизвестная операция')
