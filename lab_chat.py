"""Local Telegram Bot API simulation, no network."""
import argparse,getpass,hashlib,sqlite3,contextlib
from pathlib import Path
from billing import read_key,digest,now,check,Fault
TEXT={'paid':'Подписка обновлена','soon':'Срок подписки скоро закончится','expired':'Срок подписки истёк'}

def run(db,key,message):
    with contextlib.closing(sqlite3.connect(db.resolve().as_uri()+'?mode=rw',uri=True)) as c,c:
        c.execute('PRAGMA foreign_keys=ON')
        c.execute('BEGIN IMMEDIATE')
        chat=message['chat']
        ident=chat['id']
        check(chat['type']=='private' and type(ident)==int and ident>0 and message['from']['id']==ident,403)
        check(c.execute('SELECT 1 FROM commerce WHERE lab=? AND notifications=1 AND checkout=1',
                        (hashlib.sha256(key).hexdigest(),)).fetchone(),403)
        recipient=digest(key.hex()+'|'+str(ident))
        command=message['text']
        if command.startswith('/start '):
            row=c.execute("""SELECT l.customer FROM lab_chat l JOIN cabinet a ON a.customer=l.customer
                WHERE l.pairing=? AND l.deadline>? AND a.expires>? AND a.opt_in=1""",
                (digest(command[7:]),now(),now())).fetchone()
            check(row and not c.execute('SELECT 1 FROM lab_chat WHERE recipient=?',(recipient,)).fetchone(),403)
            c.execute('UPDATE lab_chat SET pairing=NULL,deadline=NULL,recipient=? WHERE customer=?',(recipient,row[0]))
            return []
        row=c.execute("""SELECT l.customer FROM lab_chat l JOIN cabinet a ON a.customer=l.customer
          WHERE l.recipient=? AND a.expires>? AND a.opt_in=1""",(recipient,now())).fetchone()
        check(row,403)
        if command=='/stop':
            c.execute('DELETE FROM lab_chat WHERE customer=?',(row[0],))
            return []
        check(command=='/poll')
        output=[dict(method='sendMessage',chat_id=ident,text=TEXT[k]) for k, in c.execute(
            'SELECT kind FROM lab_delivery WHERE customer=? ORDER BY created,rowid',(row[0],))]
        c.execute('DELETE FROM lab_delivery WHERE customer=?',(row[0],))
        return output

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('db',type=Path)
    p.add_argument('key',type=Path)
    p.add_argument('action',choices=['start','poll','stop'])
    p.add_argument('--fixture',type=int,default=1)
    a=p.parse_args()
    message={'chat':{'type':'private','id':a.fixture},'from':{'id':a.fixture},
             'text':'/'+a.action+(' '+getpass.getpass('Код симулятора ') if a.action=='start' else '')}
    try:
        rows=run(a.db,read_key(a.key),message)
        print('Локальных сообщений',len(rows))
        for item in rows:print(item['text'])
    except Fault:raise SystemExit('Проверьте код, согласие и режим стенда')
