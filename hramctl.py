"""Trusted bootstrap, installed separately from app versions. Python 3.11+."""
import hashlib,json,os,re,shutil,ssl,stat,subprocess,sys,tempfile,time,urllib.request,urllib.parse,zipfile
from pathlib import Path

BASE=Path('/opt/hramservers')
ETC=Path('/etc/hramservers')
DB=Path('/var/lib/hramservers/grid.db')
REPO='HramXX/HramServers'
API='https://api.github.com/repos/'+REPO+'/releases?per_page=100'
LIMIT=16*1024**2

def require(ok,message):
    if not ok:raise ValueError(message)

def version(v):
    m=re.fullmatch(r'(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(alpha|beta|rc)\.([1-9]\d*|0))?',v,re.ASCII)
    require(m and len(v)<64,'Invalid SemVer')
    return (*map(int,m.groups()[:3]),('alpha','beta','rc',None).index(m[4]),int(m[5] or 0))

def atomic(path,data,mode=0o644):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    os.chmod(f.name,mode);os.replace(f.name,path)
    if os.name=='posix':
        fd=os.open(path.parent,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)

def write(path,data,mode=0o644):
    atomic(path,json.dumps(data,ensure_ascii=False).encode(),mode)

def read(path):return json.loads(path.read_bytes())

def allowed(url):
    u=urllib.parse.urlsplit(url)
    require(u.scheme=='https' and u.netloc in ('github.com','api.github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'),'Untrusted host')

class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        allowed(newurl)
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def fetch(url,limit):
    allowed(url)
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),Redirect())
    with opener.open(urllib.request.Request(url,headers={'User-Agent':'HramServers-updater'}),timeout=20) as r:
        data=r.read(limit+1)
        require(len(data)<=limit,'Download too large')
        return data

def latest(channel,get):
    require(channel in ('stable','preview'),'Invalid channel')
    choices=[]
    for row in json.loads(get(API,4*1024**2)):
        if row.get('draft',True):continue
        tag=row.get('tag_name','')
        if not tag.startswith('v'):continue
        try:k=version(tag[1:])
        except ValueError:continue
        if row.get('prerelease')!=(k[3]!=3):continue
        if channel=='stable' and k[3]!=3:continue
        choices.append((k,tag[1:]))
    require(choices,'No eligible release')
    return max(choices)[1]

def verify(key,manifest,sig):
    der=subprocess.check_output(['openssl','pkey','-pubin','-in',str(key),'-outform','DER'])
    require(len(der)==44 and der[:12].hex()=='302a300506032b6570032100' and len(sig)==64,'Ed25519 required')
    with tempfile.TemporaryDirectory() as d:
        m=Path(d)/'manifest';f=Path(d)/'signature'
        m.write_bytes(manifest);f.write_bytes(sig)
        r=subprocess.run(['openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',str(key),'-in',str(m),'-sigfile',str(f)],capture_output=True)
        require(r.returncode==0,'Invalid signature')

def download(v,key,get,package=True):
    version(v)
    base='https://github.com/'+REPO+'/releases/download/v'+v+'/'
    raw=get(base+'manifest.json',8192)
    verify(key,raw,get(base+'manifest.sig',64))
    m=json.loads(raw)
    require(m['repo']==REPO and m['version']==v and m['file']=='panel.zip' and m['format']==1,'Release mismatch')
    require(0<m['size']<=LIMIT and re.fullmatch('[0-9a-f]{64}',m['sha256']),'Invalid metadata')
    if not package:return
    data=get(base+'panel.zip',m['size'])
    require(len(data)==m['size'] and hashlib.sha256(data).hexdigest()==m['sha256'],'Hash mismatch')
    return data

def extract(data,target,v):
    import io
    target.mkdir()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        require(len(z.infolist())<=128,'Too many files')
        total=0
        for i in z.infolist():
            name=i.filename
            require(i.orig_filename==name and re.fullmatch(r'(public/)?[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*',name),'Bad path')
            require(stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'Special file')
            total+=i.file_size
            require(total<=32*1024**2,'Expanded size limit')
            dest=target/name
            dest.parent.mkdir(exist_ok=True)
            with dest.open('xb') as f:f.write(z.read(i))
    for name in ('server.py','migrate.py','public/index.html','public/app.js','public/style.css','public/qrcode.js','LICENSE','THIRD_PARTY.txt','source.zip'):
        require((target/name).is_file(),'Incomplete release')
    require(hashlib.sha256((target/'LICENSE').read_bytes()).hexdigest()=='8486a10c4393cee1c25392769ddd3b2d6c242d6ec7928e1414efff7dfb2f07ef','Invalid LICENSE')
    require((target/'THIRD_PARTY.txt').stat().st_size>0,'Empty notices')
    with zipfile.ZipFile(target/'source.zip') as src:
        for item in ('LICENSE','THIRD_PARTY.txt','VERSION','server.py'):
            require(src.getinfo(item).file_size==(target/item).stat().st_size and src.read(item)==(target/item).read_bytes(),'Source mismatch')
    require((target/'VERSION').read_text().strip()==v,'Version mismatch')

def command(*args,**kw):
    return subprocess.run(args,check=True,timeout=120,**kw)

class Linux:
    def stop(self):command('systemctl','stop','hramservers.service')
    def start(self,v):
        command('systemctl','start','hramservers.service')
        client=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for _ in range(25):
            try:
                with client.open('http://127.0.0.1:4183/healthz',timeout=1) as r:
                    if json.loads(r.read(512))==dict(version=v,ready=True):return
            except (OSError,ValueError):pass
            time.sleep(.4)
        raise RuntimeError('Health check failed')
    def worker(self,app,op,**kwargs):
        command('runuser','-u','hramservers','--','/usr/bin/python3','-EBs',str(app/'migrate.py'),op,str(DB),**kwargs)
    def snapshot(self,app,path):
        with path.open('xb') as f:
            self.worker(app,'export',stdout=f)
            f.flush();os.fsync(f.fileno())
    def restore(self,app,path):
        with path.open('rb') as f:self.worker(app,'restore',stdin=f)
    def migrate(self,app):self.worker(app,'migrate')

class Manager:
    def __init__(self,base,conf,service,get=fetch):
        self.base=base;self.conf=conf;self.s=service;self.get=get
        self.active=base/'active';self.pending=base/'pending';self.status=base/'status.json'
        self.releases=base/'versions'
    def current(self):
        v=self.active.read_text().strip();version(v);return v
    def recover(self,boot=False,failed=False):
        if not self.pending.exists():return
        b=read(self.pending)
        old=b['old'];version(old)
        phase=b.get('phase','migration')
        phases={'backup':'копирование','migration':'миграция','health':'проверка запуска'}
        require(phase in phases,'Unknown phase')
        reason=('Сбой' if failed else 'Прерывание')+' · '+phases[phase]
        if phase!='backup':
            require(re.fullmatch(r'[a-zA-Z0-9_-]+',b['folder']),'Invalid backup')
            folder=self.base/'backups'/b['folder']
            if not boot:self.s.stop()
            self.s.restore(self.releases/old,folder/'db')
            for name in ('settings.json','origin','release.pem'):
                if (folder/name).exists():atomic(self.conf/name,(folder/name).read_bytes())
            atomic(self.active,old.encode())
        if not boot:self.s.start(old)
        cfg=read(self.conf/'settings.json')
        stamp=int(time.time())
        event=dict(version=old,reason=reason,at=stamp,boot=boot)
        state=dict(channel=cfg['channel'],auto=cfg['auto'],checked=stamp,current=old,
                   state='Восстановлено '+old+' · '+reason,recovery=event)
        write(self.status,state)
        self.pending.unlink()
        return state
    def apply(self,v,data):
        old=self.current()
        require(version(v)>version(old),'Downgrade blocked')
        dest=self.releases/v
        with tempfile.TemporaryDirectory(dir=self.releases) as d:
            stage=Path(d)/'ready'
            extract(data,stage,v)
            if dest.exists():dest.rename(Path(d)/'previous-failed')
            stage.rename(dest)
        folder=Path(tempfile.mkdtemp(dir=self.base/'backups'))
        write(self.pending,dict(old=old,phase='backup'),0o600)
        try:
            self.s.stop()
            self.s.snapshot(self.releases/old,folder/'db')
            for name in ('settings.json','origin','release.pem'):
                if (self.conf/name).exists():atomic(folder/name,(self.conf/name).read_bytes(),0o600)
            write(self.pending,dict(old=old,folder=folder.name,phase='migration'),0o600)
            self.s.migrate(dest)
            write(self.pending,dict(old=old,folder=folder.name,phase='health'),0o600)
            atomic(self.active,v.encode())
            self.s.start(v)
            self.pending.unlink()
        except Exception:
            self.recovered=self.recover(failed=True)
            raise
    def run(self,action):
        self.recovered=None
        if self.recover():return
        cfg=read(self.conf/'settings.json')
        state=dict(channel=cfg['channel'],auto=cfg['auto'],checked=int(time.time()),state='Проверка')
        if self.status.exists():
            previous=read(self.status).get('recovery')
            if previous:state['recovery']=previous
        write(self.status,state)
        try:
            key=self.conf/'release.pem'
            require(key.is_file(),'No pinned key')
            v=latest(cfg['channel'],self.get)
            old=self.current()
            require(version(v)>=version(old),'Downgrade blocked')
            install=v!=old and (action=='update' or (action=='timer' and cfg['auto'] is True))
            data=download(v,key,self.get,install)
            state.update(available=v,state='Актуально' if v==old else 'Доступно')
            if install:
                self.apply(v,data)
                state['state']='Установлено'
        except Exception as e:
            if self.recovered:state=self.recovered
            else:
                state.pop('available',None)
                state['state']='Ошибка · '+(str(e)[:100] if type(e)==ValueError else type(e).__name__)
            raise
        finally:write(self.status,state);print(json.dumps(state,ensure_ascii=False))

def main():
    import fcntl
    require(os.geteuid()==0,'Run via sudo')
    os.umask(0o022)
    lock=(BASE/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    manager=Manager(BASE,ETC,Linux())
    a=sys.argv[1:]
    if a==['boot']:manager.recover(True)
    elif a==['recover']:manager.recover()
    elif a==['status']:print(manager.current(),read(ETC/'settings.json'),read(manager.status))
    elif len(a)==2 and a[0] in ('channel','auto'):
        manager.recover()
        cfg=read(ETC/'settings.json')
        if a[0]=='auto':
            require(a[1] in ('on','off'),'on/off');cfg['auto']=a[1]=='on'
        else:
            require(a[1] in ('preview','stable'),'preview/stable');cfg['channel']=a[1]
        write(ETC/'settings.json',cfg)
        write(manager.status,dict(**cfg,state='Настройки сохранены'))
    elif a in (['check'],['update'],['timer']):manager.run(a[0])
    else:raise SystemExit('check | update | status | auto on/off | channel stable/preview | recover')

if __name__=='__main__':main()
