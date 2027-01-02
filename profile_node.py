import sys,re
from pathlib import Path
import server

def set_profile(db,node,*args):
    if not Path(db).is_file():raise ValueError('Missing database')
    store=server.Store(db)
    with store.db() as c:
        if not c.execute('SELECT id FROM nodes WHERE id=?',(node,)).fetchone():raise ValueError('Missing node')
        wire=c.execute('SELECT wire FROM nodes WHERE id=?',(node,)).fetchone()[0]
        if wire=='pq':raise ValueError('Fixed PQ TLS profile')
        if wire=='ss2022':raise ValueError('SS2022 uses AEAD')
        if wire=='trojan' and args==('tls',) or wire in ('vmess','hy2','tuic','anytls') and args!=('tls',):raise ValueError('Incompatible transport')
        if args==('tls',):c.execute('DELETE FROM reality WHERE node=?',(node,))
        else:
            sni,pub,sid=args
            if not re.fullmatch('[a-zA-Z0-9_-]{43}',pub) or not re.fullmatch('[0-9a-f]{16}',sid):raise ValueError('Invalid public parameters')
            c.execute('INSERT OR REPLACE INTO reality VALUES(?,?,?,?)',(node,server.host(sni),pub,sid))
        store.audit(c,'Transport profile',node)

if __name__=='__main__':set_profile(*sys.argv[1:])
