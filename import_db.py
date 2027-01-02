"""Offline migration of a trusted, stopped 1.1 instance into a NEW file."""
import os,sys,sqlite3,tempfile,getpass
from pathlib import Path
from contextlib import closing
import server,migrate,manage

def transfer(source,target,login,password):
    if not source.is_file() or target.exists():raise ValueError('Require source and unused target')
    with tempfile.TemporaryDirectory(dir=target.parent) as folder:
        db=Path(folder)/'migration.db'
        manage.snapshot(source,db)
        migrate.work('migrate',db)
        s=server.Store(db)
        with s.db() as c:
            c.execute('DELETE FROM cabinet')
            c.execute("UPDATE orders SET state='cancelled' WHERE state='pending'")
            c.execute('UPDATE commerce SET checkout=0,notifications=0,lab=NULL')
            c.execute('DELETE FROM viewers')
            c.execute('DELETE FROM api_keys')
            c.execute('DELETE FROM web_sessions')
            # A replacement owner reuses the fixed subject 'owner'.
            c.execute('PRAGMA secure_delete=ON')
            for table in ('mfa_pending','mfa_challenges','mfa_limits','mfa_codes','mfa'):
                c.execute('DELETE FROM '+table)
            c.execute('DELETE FROM admin')
            s.audit(c,'Offline migration','Administrator replaced')
        s.init(login,password)
        migrate.validate(db)
        os.link(db,target)

if __name__=='__main__':
    os.umask(0o077)
    if len(sys.argv)!=4:sys.exit('python3 import_db.py SOURCE NEW_DATABASE NEW_LOGIN')
    password=getpass.getpass('Новый пароль: ')
    if password!=password.strip() or password!=getpass.getpass('Повторите: '):sys.exit('Проверьте пароль')
    transfer(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3],password)
