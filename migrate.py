"""Database worker. Run as the application account with service stopped."""
import sys,sqlite3,os,tempfile,shutil
from pathlib import Path
import server

def validate(db):
    with sqlite3.connect(db) as c:
        if c.execute('PRAGMA integrity_check').fetchone()[0]!='ok' or c.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('Database integrity')
        if c.execute('SELECT count(*) FROM admin').fetchone()[0]!=1:raise ValueError('Missing administrator')
    c.close()

def work(op,db):
    if op=='migrate':
        validate(db)
        server.Store(db)
        validate(db)
        return
    with tempfile.TemporaryDirectory(dir=db.parent) as d:
        tmp=Path(d)/'copy'
        if op=='export':
            validate(db)
            src=sqlite3.connect(db);dst=sqlite3.connect(tmp)
            try:src.backup(dst)
            finally:src.close();dst.close()
            validate(tmp)
            with tmp.open('rb') as f:shutil.copyfileobj(f,sys.stdout.buffer)
        elif op=='restore':
            with tmp.open('xb') as f:
                shutil.copyfileobj(sys.stdin.buffer,f);f.flush();os.fsync(f.fileno())
            validate(tmp)
            for suffix in ('-wal','-shm','-journal'):Path(str(db)+suffix).unlink(missing_ok=True)
            os.replace(tmp,db)
        else:raise ValueError('Invalid operation')
if __name__=='__main__':
    os.umask(0o077)
    work(sys.argv[1],Path(sys.argv[2]))
