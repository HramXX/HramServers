"""Isolated Checkout simulator. No network transport or live payment mode."""
import hashlib,hmac,json,re,secrets,time,uuid,sqlite3
from pathlib import Path
from access import Forbidden,Unauthorized,digest,now,uid,only_owner

SCHEMA="""
CREATE TABLE IF NOT EXISTS commerce(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  lab TEXT,checkout INTEGER NOT NULL DEFAULT 0,notifications INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS cabinet(customer TEXT PRIMARY KEY REFERENCES customers(id) ON DELETE CASCADE,
  code_hash TEXT UNIQUE NOT NULL,expires INTEGER NOT NULL,opt_in INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS cabinet_sessions(digest TEXT PRIMARY KEY,
  customer TEXT REFERENCES cabinet(customer) ON DELETE CASCADE,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY,customer TEXT NOT NULL,customer_name TEXT NOT NULL,
  plan TEXT NOT NULL,title TEXT NOT NULL,days INTEGER NOT NULL,amount INTEGER NOT NULL,currency TEXT NOT NULL,
  created INTEGER NOT NULL,deadline INTEGER NOT NULL,session TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL CHECK(state IN ('pending','paid','expired','cancelled','failed','invalidated')),
  payment TEXT UNIQUE,paid INTEGER,until_ts INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS one_order ON orders(customer) WHERE state='pending';
CREATE INDEX IF NOT EXISTS own_orders ON orders(customer,created);
CREATE TABLE IF NOT EXISTS payment_events(id TEXT PRIMARY KEY,order_id TEXT NOT NULL,received INTEGER NOT NULL,body_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS inbox(customer TEXT NOT NULL REFERENCES cabinet(customer) ON DELETE CASCADE,
  topic TEXT,kind TEXT,created INTEGER,PRIMARY KEY(customer,topic));
CREATE TABLE IF NOT EXISTS lab_chat(customer TEXT PRIMARY KEY REFERENCES cabinet(customer) ON DELETE CASCADE,
  pairing TEXT UNIQUE,deadline INTEGER,recipient TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS lab_delivery(customer TEXT REFERENCES lab_chat(customer) ON DELETE CASCADE,
  topic TEXT,kind TEXT,created INTEGER,PRIMARY KEY(customer,topic));
CREATE TRIGGER IF NOT EXISTS stop_chat AFTER UPDATE OF opt_in ON cabinet WHEN NEW.opt_in=0
BEGIN DELETE FROM lab_chat WHERE customer=OLD.customer; END;
CREATE TRIGGER IF NOT EXISTS queue_chat AFTER INSERT ON inbox
WHEN EXISTS(SELECT 1 FROM lab_chat WHERE customer=NEW.customer AND recipient IS NOT NULL)
BEGIN INSERT OR IGNORE INTO lab_delivery VALUES(NEW.customer,NEW.topic,NEW.kind,NEW.created); END;
CREATE TRIGGER IF NOT EXISTS order_terms BEFORE UPDATE OF customer,plan,title,days,amount,currency,created,deadline,session,id,customer_name ON orders
BEGIN SELECT RAISE(ABORT,'Immutable terms'); END;
CREATE TRIGGER IF NOT EXISTS order_final BEFORE UPDATE OF state,payment,paid,until_ts ON orders WHEN OLD.state!='pending'
BEGIN SELECT RAISE(ABORT,'Final order'); END;
CREATE TRIGGER IF NOT EXISTS price_change AFTER UPDATE ON plans
WHEN OLD.name!=NEW.name OR OLD.price!=NEW.price OR OLD.days!=NEW.days
BEGIN UPDATE orders SET state='invalidated' WHERE plan=OLD.id AND state='pending'; END;
CREATE TRIGGER IF NOT EXISTS plan_removed AFTER DELETE ON plans
BEGIN UPDATE orders SET state='invalidated' WHERE plan=OLD.id AND state='pending'; END;
CREATE TRIGGER IF NOT EXISTS account_change AFTER UPDATE ON customers
WHEN OLD.enabled!=NEW.enabled OR OLD.plan IS NOT NEW.plan OR OLD.expires!=NEW.expires OR OLD.secret!=NEW.secret
BEGIN UPDATE orders SET state='invalidated' WHERE customer=OLD.id AND state='pending'; END;
CREATE TRIGGER IF NOT EXISTS revoke_code AFTER UPDATE OF secret ON customers WHEN OLD.secret!=NEW.secret
BEGIN DELETE FROM cabinet WHERE customer=OLD.id; END;
CREATE TRIGGER IF NOT EXISTS account_removed BEFORE DELETE ON customers
BEGIN UPDATE orders SET state='invalidated' WHERE customer=OLD.id AND state='pending'; END;
"""
FIELDS='id,plan,title,days,amount,currency,created,deadline,state,paid,until_ts'
class Fault(Exception):
    def __init__(self,status,text):self.status=status;self.text=text
def check(valid,status=400,text='Проверьте данные'):
    if not valid:raise Fault(status,text)

def read_key(path):
    import os
    p=Path(path)
    check(p.is_file() and not p.is_symlink() and (os.name!='posix' or not p.stat().st_mode & 0o077),400,'Нужен закрытый тестовый файл 0600')
    raw=p.read_bytes()
    check(len(raw)==32,400,'Неверный формат ключа стенда')
    return raw

def bind(c,key,fresh):
    if key and not fresh:
        row=c.execute('SELECT lab FROM commerce WHERE singleton=1').fetchone()
        check(row and row[0]==hashlib.sha256(key).hexdigest(),403,'Для тестового режима нужна новая БД или исходный ключ стенда')
    c.execute('INSERT OR IGNORE INTO commerce(singleton,lab) VALUES(1,?)',(hashlib.sha256(key).hexdigest() if key else None,))

def options(c,key):
    row=c.execute('SELECT * FROM commerce WHERE singleton=1').fetchone()
    lab=bool(key and row['lab']==hashlib.sha256(key).hexdigest())
    return dict(lab=lab,checkout=lab and bool(row['checkout']),notifications=bool(row['notifications']))

def expire(c):
    c.execute("UPDATE orders SET state='expired' WHERE state='pending' AND deadline<=?",(now(),))
    c.execute('DELETE FROM cabinet_sessions WHERE expires<=?',(now(),))
    c.execute('DELETE FROM lab_chat WHERE deadline<=? OR customer IN (SELECT customer FROM cabinet WHERE expires<=?)',(now(),now()))

def notify(c,customer,topic,kind):
    c.execute("""INSERT OR IGNORE INTO inbox(customer,topic,kind,created)
        SELECT customer,?,?,? FROM cabinet WHERE customer=? AND opt_in=1 AND expires>?
        AND EXISTS(SELECT 1 FROM commerce WHERE notifications=1)""",(topic,kind,now(),customer,now()))

def tick(store):
    with store.db() as c:
        c.execute('BEGIN IMMEDIATE')
        expire(c)
        if not options(c,store.lab_key)['notifications']:return
        rows=c.execute("""SELECT u.id,u.expires FROM customers u JOIN cabinet a ON a.customer=u.id
            WHERE a.opt_in=1 AND a.expires>? AND u.enabled=1 AND u.expires BETWEEN ? AND ?""",
            (now(),now()-7*86400,now()+7*86400)).fetchall()
        for row in rows:
            kind='expired' if row['expires']<=now() else 'soon'
            notify(c,row['id'],kind+str(row['expires']),kind)

def admin(s,c,p,b):
    only_owner(p)
    op=b.get('op')
    if op=='configure':
        checkout=b.get('checkout');alerts=b.get('notifications')
        check(type(checkout)==type(alerts)==bool)
        if checkout and not options(c,s.lab_key)['lab']:raise Forbidden()
        c.execute('UPDATE commerce SET checkout=?,notifications=?',(checkout,alerts))
        if not checkout:c.execute('DELETE FROM lab_chat')
        if not checkout:c.execute("UPDATE orders SET state='cancelled' WHERE state='pending'")
        if not alerts:c.execute('UPDATE cabinet SET opt_in=0')
        s.audit(c,'Кабинет · настройки',f'Тестовый режим {int(checkout)}, уведомления {int(alerts)}')
        return options(c,s.lab_key)
    check(op in ('issue','revoke'))
    ident=b.get('customer')
    check(c.execute('SELECT 1 FROM customers WHERE id=?',(ident,)).fetchone(),404,'Нет клиента')
    c.execute("UPDATE orders SET state='cancelled' WHERE customer=? AND state='pending'",(ident,))
    c.execute('DELETE FROM cabinet WHERE customer=?',(ident,))
    s.audit(c,'Кабинет · '+op,ident)
    if op=='revoke':return {}
    raw='hc_'+secrets.token_urlsafe(32)
    deadline=now()+30*86400
    c.execute('INSERT INTO cabinet(customer,code_hash,expires) VALUES(?,?,?)',(ident,digest(raw),deadline))
    return dict(code=raw,expires=deadline)

def admin_state(s,p,data):
    with s.db() as c:
        if p.owner:
            data['commerce']=options(c,s.lab_key)
            codes=dict(c.execute('SELECT customer,expires FROM cabinet'))
            for x in data['customers']:x['cabinet_until']=codes.get(x['id'])
        if 'finance.read' in p.scopes:
            data['orders']=s.list(c,'SELECT customer_name,'+FIELDS+' FROM orders ORDER BY created DESC LIMIT 200')
            for x in data['orders']:
                if x['state']=='pending' and x['deadline']<=now():x['state']='expired'

def sign(key,body,stamp):
    return hmac.new(key,str(stamp).encode()+b'.'+body,hashlib.sha256).hexdigest()
def verify(key,body,header):
    if not key:raise Forbidden()
    fields=[v.strip().split('=',1) for v in header.split(',')]
    ts=[v[1] for v in fields if len(v)==2 and v[0]=='t']
    if len(ts)!=1 or not re.fullmatch('[0-9]{1,12}',ts[0]) or abs(now()-int(ts[0]))>300:raise Unauthorized()
    expected=sign(key,body,int(ts[0]))
    if not any(len(v)==2 and v[0]=='v1' and re.fullmatch('[0-9a-f]{64}',v[1]) and hmac.compare_digest(v[1],expected) for v in fields):raise Unauthorized()

def mock_checkout(fields):
    return dict(id='cs_test_'+secrets.token_hex(18),object='checkout.session',mode='payment',livemode=False,
        client_reference_id=fields['client_reference_id'],amount_total=fields['line_items[0][price_data][unit_amount]'],
        currency=fields['line_items[0][price_data][currency]'],expires_at=fields['expires_at'])

def order(s,c,user,b,transport=mock_checkout):
    check(options(c,s.lab_key)['checkout'],403,'Оплата недоступна')
    check(set(b)=={'plan'} and isinstance(b['plan'],str))
    check(user['enabled'],403,'Доступ приостановлен')
    check(not c.execute("SELECT 1 FROM orders WHERE customer=? AND state='pending'",(user['id'],)).fetchone(),409,'Сначала закройте текущий счёт')
    plan=c.execute('SELECT * FROM plans WHERE id=? AND price>0',(b['plan'],)).fetchone()
    check(plan,404,'Тариф недоступен')
    ident=uid();stamp=now();deadline=stamp+3600
    fields={'mode':'payment','client_reference_id':ident,'expires_at':deadline,'line_items[0][quantity]':1,
        'line_items[0][price_data][currency]':'rub','line_items[0][price_data][unit_amount]':plan['price'],
        'line_items[0][price_data][product_data][name]':plan['name'],'metadata[customer]':user['id'],'metadata[plan]':plan['id']}
    result=transport(fields)
    check(result.get('livemode') is False and result.get('mode')=='payment' and result.get('client_reference_id')==ident
          and result.get('amount_total')==plan['price'] and result.get('currency')=='rub' and result.get('expires_at')==deadline
          and re.fullmatch('cs_test_[A-Za-z0-9]+',result.get('id','')),409,'Тестовый адаптер отклонил счёт')
    c.execute("""INSERT INTO orders(id,customer,customer_name,plan,title,days,amount,currency,created,deadline,session,state)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,'pending')""",(ident,user['id'],user['name'],plan['id'],plan['name'],plan['days'],plan['price'],'rub',stamp,deadline,result['id']))
    s.audit(c,'Создан тестовый счёт',ident,'customer/'+user['id'])
    return dict(id=ident,state='pending')

def webhook(s,body,header):
    verify(s.lab_key,body,header)
    e=json.loads(body)
    check(isinstance(e,dict) and e.get('livemode') is False and e.get('object')=='event')
    check(re.fullmatch('evt_[A-Za-z0-9]+',e.get('id','')))
    kind=e['type']
    check(kind in ('checkout.session.completed','checkout.session.async_payment_succeeded','checkout.session.expired','checkout.session.async_payment_failed'))
    obj=e['data']['object']
    check(isinstance(obj,dict) and obj.get('object')=='checkout.session' and obj.get('livemode') is False and obj.get('mode')=='payment')
    raw_hash=hashlib.sha256(body).hexdigest()
    with s.db() as c:
        c.execute('BEGIN IMMEDIATE')
        check(options(c,s.lab_key)['checkout'],403,'Стенд выключен')
        seen=c.execute('SELECT body_hash FROM payment_events WHERE id=?',(e['id'],)).fetchone()
        if seen:
            check(seen[0]==raw_hash,409,'Конфликт события')
            return {'duplicate':True}
        x=c.execute('SELECT * FROM orders WHERE id=?',(obj['client_reference_id'],)).fetchone()
        check(x and x['session']==obj['id'] and obj['currency']==x['currency'] and type(obj['amount_total'])==int and obj['amount_total']==x['amount']
              and obj['metadata']=={'customer':x['customer'],'plan':x['plan']},409,'Параметры счёта не совпадают')
        if x['state']=='paid':
            check(obj.get('payment_intent')==x['payment'] and obj.get('payment_status')=='paid',409)
            return {'duplicate':True}
        check(x['state']=='pending',409,'Счёт закрыт')
        c.execute('INSERT INTO payment_events VALUES(?,?,?,?)',(e['id'],x['id'],now(),raw_hash))
        stamp=now()
        if x['deadline']<=stamp or kind=='checkout.session.expired':state='expired'
        elif kind=='checkout.session.async_payment_failed':state='failed'
        else:
            check(obj.get('status')=='complete' and obj.get('payment_status')=='paid' and re.fullmatch('pi_[a-zA-Z0-9]+',obj.get('payment_intent','')),409,'Нет подтверждения')
            user=c.execute('SELECT * FROM customers WHERE id=? AND enabled=1',(x['customer'],)).fetchone()
            plan=c.execute('SELECT * FROM plans WHERE id=?',(x['plan'],)).fetchone()
            account=c.execute('SELECT 1 FROM cabinet WHERE customer=? AND expires>?',(x['customer'],stamp)).fetchone()
            check(user and account and plan and (plan['name'],plan['price'],plan['days'])==(x['title'],x['amount'],x['days']),409,'Условия изменились')
            end=max(stamp,user['expires'])+x['days']*86400
            check(end<=4102444800,409,'Срок вне диапазона')
            state='paid'
            c.execute("UPDATE orders SET state='paid',payment=?,paid=?,until_ts=? WHERE id=?",(obj['payment_intent'],stamp,end,x['id']))
            c.execute('UPDATE customers SET plan=?,expires=? WHERE id=?',(x['plan'],end,x['customer']))
            notify(c,x['customer'],x['id'],'paid')
        if state!='paid':c.execute('UPDATE orders SET state=? WHERE id=?',(state,x['id']))
        s.audit(c,'Тестовый счёт · '+state,x['id'],'mock-stripe/'+e['id'])
        return dict(state=state)

def limit(srv,bucket,max_count):
    stamp=time.monotonic()
    with srv.login_lock:
        prior=[x for x in srv.attempts.get(bucket,[]) if stamp-x<60]
        check(len(prior)<max_count,429,'Слишком много запросов. Повторите через минуту')
        srv.attempts[bucket]=prior+[stamp]

def handle(h,path,method,s):
    import http.cookies
    if path=='/api/hooks/stripe-test':
        check(method=='POST',405)
        limit(h.server,('hook',h.client_address[0]),120)
        n=int(h.headers.get('Content-Length','0'))
        check(0<n<=65536)
        return h.respond(200,webhook(s,h.rfile.read(n),h.headers.get('Stripe-Signature','')))
    if h.headers.get('Authorization') or (method=='POST' and not h.browser_post()):raise Forbidden()
    b=h.body() if method=='POST' else {}
    cookie=http.cookies.SimpleCookie()
    try:cookie.load(h.headers.get('Cookie',''))
    except http.cookies.CookieError:raise Unauthorized()
    tag=digest(cookie['grid_client'].value if 'grid_client' in cookie else '')
    attrs='; Path=/api/cabinet; HttpOnly; SameSite=Strict'+('; Secure' if h.server.origin else '')
    headers={}
    if path=='/api/cabinet/login' and method=='POST':
        limit(h.server,('cabinet',h.client_address[0]),12)
        raw=b.get('code')
        if not isinstance(raw,str) or not re.fullmatch('hc_[a-zA-Z0-9_-]{43}',raw):raise Unauthorized()
        with s.db() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT * FROM cabinet WHERE code_hash=? AND expires>?',(digest(raw),now())).fetchone()
            if not row:raise Unauthorized()
            sid=secrets.token_urlsafe(32)
            c.execute('DELETE FROM cabinet_sessions WHERE customer=?',(row['customer'],))
            c.execute('INSERT INTO cabinet_sessions VALUES(?,?,?)',(digest(sid),row['customer'],min(row['expires'],now()+7200)))
            s.audit(c,'Вход в кабинет','Сессия','customer/'+row['customer'])
        return h.respond(200,{},headers={'Set-Cookie':'grid_client='+sid+attrs+'; Max-Age=7200'})
    with s.db() as c:
        c.execute('BEGIN IMMEDIATE')
        user=c.execute('''SELECT u.*,a.opt_in,a.expires AS code_expires FROM cabinet_sessions k
           JOIN cabinet a ON a.customer=k.customer JOIN customers u ON u.id=a.customer
           WHERE k.digest=? AND k.expires>? AND a.expires>?''',(tag,now(),now())).fetchone()
        if not user:raise Unauthorized()
        cid=user['id']
        if method=='POST' and path!='/api/cabinet/logout':limit(h.server,('order',cid),20)
        expire(c)
        opt=options(c,s.lab_key)
        if method=='GET' and path=='/api/cabinet':
            usage=c.execute('SELECT COALESCE(SUM(up+down),0) FROM traffic WHERE customer=?',(cid,)).fetchone()[0]
            active=user['enabled'] and user['expires']>now() and (not user['quota'] or usage<user['quota'])
            plans=s.list(c,'SELECT id,name,price,days,description FROM plans ORDER BY price,name')
            history=s.list(c,'SELECT '+FIELDS+' FROM orders WHERE customer=? ORDER BY created DESC,rowid DESC',(cid,))
            result=dict(name=user['name'],plan=user['plan'],enabled=bool(user['enabled']),active=bool(active),
                        used=usage,quota=user['quota'],expires=user['expires'],plans=plans,orders=history,
                        opt_in=bool(user['opt_in']),options=opt,stamp=now(),
                        inbox=s.list(c,'SELECT kind,created FROM inbox WHERE customer=? ORDER BY created DESC LIMIT 30',(cid,)))
            if opt['checkout'] and user['opt_in']:
                chat=c.execute('SELECT recipient FROM lab_chat WHERE customer=?',(cid,)).fetchone()
                result['chat']='linked' if chat and chat[0] else 'pairing' if chat else 'off'
            if active:result.update(portal='/portal/'+user['secret'],subscription='/s/'+user['secret'])
        elif method=='GET' and re.fullmatch('/api/cabinet/orders/[a-f0-9-]+',path):
            x=c.execute('SELECT '+FIELDS+' FROM orders WHERE customer=? AND id=?',(cid,path.split('/')[-1])).fetchone()
            check(x,404,'Счёт не найден')
            result=dict(x)
        elif method=='POST' and path=='/api/cabinet/logout':
            c.execute('DELETE FROM cabinet_sessions WHERE digest=?',(tag,))
            headers={'Set-Cookie':'grid_client='+attrs+'; Max-Age=0'}
            result={}
        elif method=='POST' and path=='/api/cabinet/orders':
            result=order(s,c,user,b)
        elif method=='POST' and path=='/api/cabinet/cancel':
            check(set(b)=={'id'})
            check(c.execute("UPDATE orders SET state='cancelled' WHERE customer=? AND id=? AND state='pending'",(cid,b['id'])).rowcount,409,'Открытый счёт не найден')
            s.audit(c,'Отмена тестового счёта',b['id'],'customer/'+cid)
            result={}
        elif method=='POST' and path=='/api/cabinet/chat':
            if not (opt['checkout'] and opt['notifications'] and user['opt_in']):raise Forbidden()
            check(b in ({'op':'pair'},{'op':'stop'}))
            c.execute('DELETE FROM lab_chat WHERE customer=?',(cid,))
            result={}
            if b['op']=='pair':
                code=secrets.token_urlsafe(24)
                c.execute('INSERT INTO lab_chat VALUES(?,?,?,NULL)',(cid,digest(code),now()+300))
                result={'code':code}
            s.audit(c,'Telegram · стенд',b['op'],'customer/'+cid)
        elif method=='POST' and path=='/api/cabinet/consent':
            check(set(b)=={'opt_in'} and type(b['opt_in'])==bool)
            if b['opt_in'] and not opt['notifications']:raise Forbidden()
            c.execute('UPDATE cabinet SET opt_in=? WHERE customer=?',(b['opt_in'],cid))
            s.audit(c,'Уведомления','Разрешены' if b['opt_in'] else 'Отозваны','customer/'+cid)
            result={}
        else:raise Forbidden()
    return h.respond(200,result,headers=headers)
