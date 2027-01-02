"""Browser-only second factor. Calls use the same immediate transaction as session issuance."""
import base64,hmac,re,secrets,time
import access

SCHEMA="""
CREATE TABLE IF NOT EXISTS mfa(subject TEXT PRIMARY KEY, secret TEXT NOT NULL, last INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mfa_codes(subject TEXT REFERENCES mfa(subject) ON DELETE CASCADE,digest TEXT NOT NULL,PRIMARY KEY(subject,digest));
CREATE TABLE IF NOT EXISTS mfa_pending(subject TEXT PRIMARY KEY,session TEXT REFERENCES web_sessions(id) ON DELETE CASCADE,secret TEXT NOT NULL,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mfa_challenges(id TEXT PRIMARY KEY,subject TEXT NOT NULL,login TEXT NOT NULL,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mfa_limits(subject TEXT PRIMARY KEY,failures INTEGER,until_ts INTEGER);
CREATE TRIGGER IF NOT EXISTS mfa_staff_update AFTER UPDATE ON staff BEGIN
 DELETE FROM mfa_challenges WHERE subject=OLD.uid;
END;
CREATE TRIGGER IF NOT EXISTS mfa_staff_delete AFTER DELETE ON staff BEGIN
 DELETE FROM mfa_challenges WHERE subject=OLD.uid;
 DELETE FROM mfa_pending WHERE subject=OLD.uid;
 DELETE FROM mfa_limits WHERE subject=OLD.uid;
 DELETE FROM mfa WHERE subject=OLD.uid;
END;
"""
def now():return int(time.time())
def totp(secret,counter,digits=6):
    mac=hmac.digest(base64.b32decode(secret),counter.to_bytes(8,'big'),'sha1')
    offset=mac[-1]&15
    value=int.from_bytes(mac[offset:offset+4],'big')&0x7fffffff
    return str(value%10**digits).zfill(digits)

def step(secret,code,last):
    if not re.fullmatch('[0-9]{6}',code):return None
    current=now()//30
    for tick in (current,current-1,current+1):
        if tick>last and hmac.compare_digest(totp(secret,tick),code):return tick

def limited(c,uid):
    row=c.execute('SELECT failures,until_ts FROM mfa_limits WHERE subject=?',(uid,)).fetchone()
    return row and row[0]>=5 and row[1]>now()

def failure(c,uid,status):
    c.execute('DELETE FROM mfa_limits WHERE until_ts<=?',(now(),))
    c.execute('INSERT INTO mfa_limits VALUES(?,1,?) ON CONFLICT(subject) DO UPDATE SET failures=failures+1,until_ts=excluded.until_ts',(uid,now()+120))
    if limited(c,uid):c.execute('DELETE FROM mfa_challenges WHERE subject=?',(uid,))
    return status,dict(error='Не удалось подтвердить вход. Проверьте данные и используйте новый код.')

WAIT=(429,dict(error='Слишком много попыток. Подождите две минуты.'))
def clear(c,uid):
    for table in ('mfa_limits','mfa_pending','mfa_challenges'):
        c.execute('DELETE FROM '+table+' WHERE subject=?',(uid,))

def challenge(c,a,instance,binding):
    uid=a['uid']
    if not c.execute('SELECT 1 FROM mfa WHERE subject=?',(uid,)).fetchone():return None
    if limited(c,uid):return WAIT
    nonce=secrets.token_urlsafe(32)
    c.execute('DELETE FROM mfa_challenges WHERE expires<=?',(now(),))
    c.execute('INSERT INTO mfa_challenges VALUES(?,?,?,?)',(access.digest(instance+binding+nonce),uid,a['login'],now()+120))
    return 202,dict(challenge=nonce,ttl=120)

def consume(c,row,code,recovery):
    uid=row['subject']
    tick=step(row['secret'],code,row['last'])
    if tick is not None:
        return c.execute('UPDATE mfa SET last=? WHERE subject=? AND last<?',(tick,uid,tick)).rowcount
    if recovery and re.fullmatch('[a-fA-F0-9]{32}',code):
        return c.execute('DELETE FROM mfa_codes WHERE subject=? AND digest=?',(uid,access.digest(code.lower()))).rowcount
    return False

def finish(c,b,instance,binding,token,audit):
    nonce=b.get('challenge')
    if not binding or not isinstance(nonce,str) or len(nonce)!=43:raise access.Unauthorized()
    key=access.digest(instance+binding+nonce)
    row=c.execute('SELECT * FROM mfa_challenges JOIN mfa USING(subject) WHERE id=? AND expires>?',(key,now())).fetchone()
    if not row:raise access.Unauthorized()
    uid=row['subject'];a=access.account(c,row['login'])
    if not a or a['uid']!=uid:raise access.Unauthorized()
    if limited(c,uid):return WAIT
    code=str(b.get('code','')).strip()
    actor=a['role']+'/'+a['login']+' #'+uid
    if not consume(c,row,code,True):
        audit(c,'Ошибка второго фактора','Вход',actor)
        return failure(c,uid,401)
    c.execute('DELETE FROM mfa_challenges WHERE id=?',(key,))
    c.execute('DELETE FROM mfa_limits WHERE subject=?',(uid,))
    access.issue_session(c,a,token)
    audit(c,'Вход','Резервный код' if len(code)==32 else 'TOTP',actor)
    return 200,dict(ok=True)

def codes(c,uid):
    values=[secrets.token_hex(16) for _ in range(10)]
    c.execute('DELETE FROM mfa_codes WHERE subject=?',(uid,))
    c.executemany('INSERT INTO mfa_codes VALUES(?,?)',[(uid,access.digest(v)) for v in values])
    return dict(codes=values)

def manage(c,p,b,audit,password_hash):
    uid=p.subject
    row=c.execute('SELECT * FROM mfa WHERE subject=?',(uid,)).fetchone()
    if b is None:
        sessions=[dict(v) for v in c.execute('SELECT id,created,seen,expires FROM web_sessions WHERE subject=? AND expires>? AND seen>? ORDER BY seen DESC',(uid,access.now(),access.now()-1800))]
        return 200,dict(enabled=bool(row),sessions=sessions,current=p.id,remaining=c.execute('SELECT count(*) FROM mfa_codes WHERE subject=?',(uid,)).fetchone()[0])
    op=b.get('op')
    if op=='revoke':
        if not c.execute('DELETE FROM web_sessions WHERE subject=? AND id=? AND id<>?',(uid,str(b.get('id')),p.id)).rowcount:raise access.Forbidden()
        audit(c,'Сессия завершена',p.login)
        return 200,{}
    if op not in ('begin','confirm','disable','regenerate') or bool(row)!=(op in ('disable','regenerate')):raise access.Forbidden()
    if limited(c,uid):return WAIT
    if op!='confirm':
        a=access.account(c,p.login)
        pwd=b.get('password')
        if not isinstance(pwd,str) or not hmac.compare_digest(password_hash(pwd,a['salt']),a['password']):return failure(c,uid,403)
    if op=='begin':
        secret=base64.b32encode(secrets.token_bytes(20)).decode()
        c.execute('DELETE FROM mfa_pending WHERE expires<=?',(now(),))
        c.execute('INSERT OR REPLACE INTO mfa_pending VALUES(?,?,?,?)',(uid,p.id,secret,now()+300))
        audit(c,'Настройка TOTP начата',p.login)
        return 200,dict(secret=secret)
    code=str(b.get('code','')).strip()
    if op=='confirm':
        pending=c.execute('SELECT secret FROM mfa_pending WHERE subject=? AND session=? AND expires>?',(uid,p.id,now())).fetchone()
        if not pending:return 403,dict(error='Настройка истекла. Начните заново.')
        tick=step(pending[0],code,-1)
        if tick is None:return failure(c,uid,403)
        c.execute('INSERT INTO mfa VALUES(?,?,?)',(uid,pending[0],tick))
    elif not consume(c,row,code,False):return failure(c,uid,403)
    clear(c,uid)
    c.execute('DELETE FROM web_sessions WHERE subject=? AND id<>?',(uid,p.id))
    if op=='disable':c.execute('DELETE FROM mfa WHERE subject=?',(uid,))
    audit(c,{'disable':'TOTP отключён','confirm':'TOTP включён','regenerate':'Резервные коды заменены'}[op],p.login)
    return 200,{} if op=='disable' else codes(c,uid)
