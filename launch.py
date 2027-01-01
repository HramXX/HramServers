import os,sys
from pathlib import Path
from hramctl import BASE,DB,ETC,version
v=(BASE/'active').read_text().strip()
version(v)
app=BASE/'versions'/v
origin=(ETC/'origin').read_text().strip()
if not DB.is_file():sys.exit('Missing database')
os.execv('/usr/bin/python3',['python3','-EBs',str(app/'server.py'),'--db',str(DB),'--origin',origin])
