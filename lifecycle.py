"""Transactional Linux setup. Only recorded files are detached. Data is retained."""
import hashlib,os,re,secrets,shutil,socket,subprocess,sys
from pathlib import Path
import hramctl as h
from release import FILES,UNITS,source_zip

ROOT=Path(__file__).resolve().parent
USER='hramservers'
def run(*args,**kw):
    return subprocess.run(args,check=True,**kw)

def check_port(port=4183):
    import errno
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        if os.name=='posix':sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        try:
            sock.bind(('127.0.0.1',port))
            sock.listen(1)
        except OSError as exc:
            if exc.errno==errno.EADDRINUSE:
                raise SystemExit(f'Порт 127.0.0.1:{port} занят. Проверьте активные службы командой ss -ltnp.') from None
            raise

def fingerprint(path):
    st=path.lstat()
    h.require(not path.is_symlink(),'Unexpected symlink '+str(path))
    return [st.st_dev,st.st_ino,hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else 'dir']

def exists(path):return os.path.lexists(path)

class Setup:
    def __init__(self,root=Path('/')):
        self.root=root
        self.base=root/'opt/hramservers'
        self.etc=root/'etc/hramservers'
        self.data=root/'var/lib/hramservers'
        self.journal=root/'var/lib/.hramservers-install.json'
        self.files={root/'usr/local/sbin/hramctl':'linux/hramctl'}
        self.files.update({root/'etc/systemd/system'/name:'linux/'+name for name in UNITS})
        self.dirs=[self.base,self.etc,self.data]
        self.paths=self.dirs+list(self.files)
    def save(self):
        h.write(self.journal,self.state,0o600)
    def record(self,path):
        self.state['objects'][str(path)]=fingerprint(path)
        self.save()
    def account(self):
        import pwd
        try:return pwd.getpwnam(USER)
        except KeyError:return None
    def validate(self):
        h.require(self.journal.is_file() and not self.journal.is_symlink(),'No trusted installer record')
        self.state=h.read(self.journal)
        h.require(re.fullmatch('[0-9a-f]{20}',self.state['id']),'Invalid transaction')
        h.require(set(self.state['objects'])<=set(map(str,self.paths)),'Unrecognized path')
        for path in self.paths:
            entry=self.state['objects'].get(str(path))
            if not entry:continue
            archived=self.archive(path)
            if not exists(path) and exists(archived):
                h.require(fingerprint(archived)==entry,'Archive changed')
                continue
            h.require(exists(path) and fingerprint(path)==entry and not exists(archived),'Conflict: '+str(path))
        account=self.account()
        if account:
            h.require(account.pw_gecos=='hram-'+self.state['id'] and account.pw_dir==str(self.data),'Account conflict')
        return account
    def archive(self,path):
        return path.with_name(path.name+'.removed-'+self.state['id'])
    def stop(self):
        if not self.state.get('activated'):return
        run('systemctl','disable','--now','hramservers-update.timer')
        run('systemctl','stop','hramservers-update.service')
        if (self.base/'pending').exists():run('/usr/local/sbin/hramctl','recover')
        run('systemctl','disable','--now','hramservers.service')
        run('systemctl','stop','hramservers-recover.service')
    def detach(self):
        account=self.validate()
        if self.state['phase']!='detaching':
            self.stop()
            self.state['phase']='detaching';self.save()
        for path in list(self.files)+self.dirs:
            entry=self.state['objects'].get(str(path))
            if not entry or not exists(path):continue
            dest=self.archive(path)
            h.require(fingerprint(path)==entry and not exists(dest),'Conflict: '+str(path))
            if path in self.dirs:
                if os.name=='posix':os.chown(path,0,0)
                path.chmod(0o700)
            path.rename(dest)
            print('Сохранено',dest)
        if self.state.get('activated'):run('systemctl','daemon-reload')
        if account:run('userdel',USER)
        self.journal.unlink()
    def begin(self):
        for path in self.paths:
            h.require(not exists(path) and path.parent.is_dir(),'Path conflict: '+str(path))
        h.require(not self.account(),'Existing user')
        self.state={'phase':'creating','id':secrets.token_hex(10),'objects':{}}
        self.save()
    def create(self,path,data=None,mode=0o755):
        if data is None:path.mkdir(mode=mode)
        else:
            with path.open('xb') as f:f.write(data)
        self.record(path)
        path.chmod(mode)
    def install(self,key,pin,origin=''):
        import grp
        h.require(sys.stdin.isatty(),'Interactive terminal required')
        h.require(re.fullmatch(r'(?:https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?)?',origin),'Invalid HTTPS origin')
        for binary in ('openssl','systemctl','useradd','userdel','runuser','getent'):
            h.require(shutil.which(binary),'Missing '+binary)
        h.require((self.root/'run/systemd/system').is_dir(),'systemd required')
        h.require(subprocess.check_output(['openssl','version']).startswith(b'OpenSSL 3.'),'OpenSSL 3 required')
        keypath=Path(key)
        h.require(keypath.is_absolute() and keypath.is_file(),'Absolute public key path required')
        pem=keypath.read_bytes()
        h.require(hashlib.sha256(pem).hexdigest()==pin.lower() and re.fullmatch(rb'-----BEGIN PUBLIC KEY-----\s+[A-Za-z0-9+/=\s]+-----END PUBLIC KEY-----\s*',pem),'Check PEM and fingerprint')
        der=subprocess.check_output(['openssl','pkey','-pubin','-outform','DER'],input=pem)
        h.require(len(der)==44 and der[:12].hex()=='302a300506032b6570032100','Ed25519 required')
        v=(ROOT/'VERSION').read_text().strip();h.version(v)
        src=source_zip(ROOT)
        if exists(self.journal):
            self.validate()
            h.require(self.state['phase']!='installed','Already installed')
            self.detach()
        try:grp.getgrnam(USER)
        except KeyError:pass
        else:raise ValueError('Group already exists')
        for name in UNITS:
            result=subprocess.run(['systemctl','show','-p','LoadState','--value',name],text=True,stdout=subprocess.PIPE,timeout=15).stdout.strip()
            h.require(result=='not-found','Existing unit '+name)
        check_port()
        print('Создайте владельца панели. Пароль от 12 до 256 символов вводится скрыто дважды.')
        login=input('Логин владельца · 3–64 знака A–Z a–z 0–9 _ . - [owner] ').strip() or 'owner'
        h.require(re.fullmatch('[a-zA-Z0-9_.-]{3,64}',login),'Invalid login')
        self.begin()
        try:
            run('useradd','--system','--user-group','--no-create-home','--home-dir',str(self.data),'--shell','/usr/sbin/nologin','--comment','hram-'+self.state['id'],USER)
            self.create(self.base);self.create(self.etc);self.create(self.data,mode=0o700)
            shutil.chown(self.data,USER,USER)
            app=self.base/'versions'/v
            (app/'public').mkdir(parents=True)
            (self.base/'backups').mkdir(mode=0o700)
            for name in FILES:shutil.copyfile(ROOT/name,app/name)
            (app/'source.zip').write_bytes(src)
            if (ROOT/'join.sh').is_file() and not (ROOT/'join.sh').is_symlink():
                shutil.copyfile(ROOT/'join.sh',app/'join.sh')
            for name in ('hramctl.py','launch.py'):shutil.copyfile(ROOT/name,self.base/name)
            (self.base/'active').write_text(v)
            (self.etc/'origin').write_text(origin)
            (self.etc/'release.pem').write_bytes(pem)
            h.write(self.etc/'settings.json',dict(channel='stable',auto=False))
            h.write(self.base/'status.json',dict(channel='stable',auto=False,state='Ожидается проверка'))
            for path,name in self.files.items():
                self.create(path,(ROOT/name).read_bytes(),0o755 if name=='linux/hramctl' else 0o644)
            old=os.umask(0o077)
            try:run('runuser','-u',USER,'--','/usr/bin/python3','-EBs',str(app/'server.py'),'--db',str(self.data/'grid.db'),'--init','--login',login,cwd='/')
            finally:os.umask(old)
            run('systemctl','daemon-reload')
            self.state['activated']=True;self.save()
            run('systemctl','enable','hramservers.service')
            h.Linux().start(v)
            if os.getenv('HRAM_OFFLINE')!='1':run('systemctl','enable','--now','hramservers-update.timer')
            self.state['phase']='installed';self.save()
        except BaseException:
            self.detach()
            raise
        print('Панель запущена на 127.0.0.1:4183')
        if __name__!='__main__' or os.environ.get('HRAM_BOOTSTRAP_CHILD')=='1':return
        if origin:print('Проверьте прокси · python3 -I bootstrap.py check',origin)
        else:print('Вход с ПК · ssh -o ExitOnForwardFailure=yes -N -L 127.0.0.1:14183:127.0.0.1:4183 USER@VPS · http://127.0.0.1:14183')
        print('Официального релиза пока нет · https://github.com/HramXX/HramServers/releases')
def main():
    import fcntl
    h.require(os.geteuid()==0 and sys.version_info>=(3,11),'Use sudo with Python 3.11+')
    os.umask(0o022)
    lock=open('/run/hramservers-install.lock','a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    setup=Setup()
    if sys.argv[1:]==['remove']:setup.detach()
    elif len(sys.argv) in (4,5) and sys.argv[1]=='install':setup.install(*sys.argv[2:])
    else:raise SystemExit('sudo bash install.sh /absolute/public.pem SHA256 [https://host] | sudo bash uninstall.sh')
if __name__=='__main__':main()
