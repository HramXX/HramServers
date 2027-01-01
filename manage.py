import argparse,getpass,sqlite3,secrets
from pathlib import Path
import server

def snapshot(source,target):
    if not Path(source).is_file():raise ValueError('Missing source')
    with open(target,'xb'):pass
    src=sqlite3.connect(source)
    dst=sqlite3.connect(target)
    try:
        src.backup(dst)
        if dst.execute('PRAGMA integrity_check').fetchone()[0]!='ok' or dst.execute('PRAGMA foreign_key_check').fetchone():raise ValueError('Invalid database')
        dst.execute('DELETE FROM sessions')
        if dst.execute("SELECT 1 FROM sqlite_master WHERE name='web_sessions'").fetchone():dst.execute('DELETE FROM web_sessions')
        dst.execute('DELETE FROM readonly_sessions') if dst.execute("SELECT 1 FROM sqlite_master WHERE name='readonly_sessions'").fetchone() else None
        if dst.execute("SELECT 1 FROM sqlite_master WHERE name='api_keys'").fetchone():dst.execute("DELETE FROM api_keys")
        if dst.execute("SELECT 1 FROM sqlite_master WHERE name='cabinet_sessions'").fetchone():dst.execute('DELETE FROM cabinet_sessions')
        dst.commit()
    finally:src.close();dst.close()

def viewer(db,login,password=None):
    with server.Store(db).db() as c:
        c.execute('BEGIN IMMEDIATE')
        if c.execute('SELECT 1 FROM admin WHERE login=?',(login,)).fetchone():raise ValueError('Reserved login')
        c.execute('DELETE FROM sessions WHERE digest IN (SELECT digest FROM readonly_sessions WHERE login=?)',(login,))
        c.execute('DELETE FROM web_sessions WHERE login=?',(login,))
        c.execute('DELETE FROM viewers WHERE login=?',(login,))
        if password is not None:
            if len(password)<14:raise ValueError('Minimum 14 characters')
            salt=secrets.token_hex(16)
            c.execute('INSERT INTO viewers VALUES(?,?,?)',(login,salt,server.password_hash(password,salt)))
        server.access.migrate(c)
        c.execute("INSERT INTO audit(action,description,created,actor) VALUES(?,?,?,'local-cli')",('Viewer removed' if password is None else 'Viewer set',login,server.now()))

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['backup','restore','viewer','remove'])
    p.add_argument('source',type=Path)
    p.add_argument('target')
    a=p.parse_args()
    if not a.source.is_file():p.error('Missing source')
    if a.action in ('backup','restore'):snapshot(a.source,a.target)
    else:viewer(a.source,server.clean(a.target),getpass.getpass().strip() if a.action=='viewer' else None)
