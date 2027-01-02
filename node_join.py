"""Node enrollment. Only local root reads transport material."""
import argparse,hashlib,hmac,io,json,os,platform,re,subprocess,sys,tempfile,urllib.error,uuid,zipfile
from pathlib import Path
import bootstrap as boot,node_setup as ns,node_agent
from node_setup import need

def platform_pin(system,arch):
    need((system,arch)==('Linux','x86_64'),'Только Linux x86_64')
    return json.loads((ns.ROOT/'xray-pins.json').read_bytes())['linux-x86_64']

def extract(pin,data):
    if pin.get('core')=='sing-box':
        import tarfile
        need(pin==ns.SING and len(data)==pin['size'] and ns.digest(data)==pin['archive'],'sing-box archive mismatch')
        member='sing-box-'+pin['version']+'-linux-amd64/sing-box'
        with tarfile.open(fileobj=io.BytesIO(data),mode='r:gz') as archive:
            found=[f for f in archive if f.name==member]
            need(len(found)==1 and found[0].isfile() and found[0].size==pin['length'],'sing-box archive layout')
            binary=archive.extractfile(found[0]).read(pin['length']+1)
        ns.verify(binary,pin['binary'],pin['version'])
        return binary
    if pin.get('core')=='hysteria':
        need(pin==ns.HY2 and len(data)==pin['size'] and ns.digest(data)==pin['binary'],'Hysteria SHA-256 or size')
        return data
    need(len(data)==pin['size'] and ns.digest(data)==pin['archive'],'Xray ZIP SHA-256')
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        need(z.namelist().count('xray')==1 and z.getinfo('xray').file_size==pin['length'],'Xray ZIP layout')
        binary=z.read('xray')
    ns.verify(binary,pin['binary'],pin['version'])
    return binary

def obtain(pin,current=None):
    if pin.get('core')=='sing-box':
        if current and (current/'sing-box').is_file():
            binary=(current/'sing-box').read_bytes()
            if ns.digest(binary)==pin['binary']:return binary
        print('Загрузка sing-box',pin['version'],'· SagerNet/sing-box',flush=True)
        url='https://github.com/SagerNet/sing-box/releases/download/v{version}/sing-box-{version}-linux-amd64.tar.gz'.format(**pin)
        return extract(pin,boot.get(url,pin['size']))
    if pin.get('core')=='hysteria':
        if current and (current/'hysteria').is_file():
            binary=(current/'hysteria').read_bytes()
            if ns.digest(binary)==pin['binary']:return extract(pin,binary)
        print('Загрузка Hysteria',pin['version'],'· apernet/hysteria · UDP',flush=True)
        return extract(pin,boot.get('https://github.com/apernet/hysteria/releases/download/app/v'+pin['version']+'/hysteria-linux-amd64',pin['size']))
    if current and (current/'xray').is_file():
        binary=(current/'xray').read_bytes()
        if ns.digest(binary)==pin['binary']:return binary
    url='https://github.com/XTLS/Xray-core/releases/download/v'+pin['version']+'/Xray-linux-64.zip'
    print('Загрузка Xray',pin['version'],'· XTLS/Xray-core',flush=True)
    return extract(pin,boot.get(url,pin['size']))

def matches(path,fields,token,binary):
    if not (path/'settings.json').exists():return False
    cfg=json.loads((path/'settings.json').read_bytes())
    return (all(cfg.get(k)==v for k,v in fields.items()) and
            hmac.compare_digest((path/'private/token').read_bytes(),token.encode()) and
            (path/fields.get('core','xray')).read_bytes()==binary)

def existing(base,panel,ident,trust):
    if not os.path.lexists(base):return None
    ns.ownership()
    need(not (base/'pending').exists(),'Run recover first')
    link=os.readlink(base/'current')
    need(re.fullmatch('v-[a-f0-9]{20}',link) and not (base/link).is_symlink(),'Unexpected active release')
    cur=base/link
    cfg=json.loads((cur/'settings.json').read_bytes())
    need(cfg['panel'].rstrip('/')==panel and cfg['id']==ident,'Этот сервер уже привязан к другому узлу')
    need(cfg.get('trust',trust)==trust,'Ключ выпуска изменился')
    old=(cur/'VERSION').read_text().strip()
    def parts(v):
        m=re.fullmatch(r'(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)\.(\d+))?',v)
        need(m,'Unknown version')
        return (*map(int,m.groups()[:3]),('alpha','beta','rc',None).index(m[4]),int(m[5] or 0))
    need(parts(old)<=parts((ns.ROOT/'VERSION').read_text().strip()),'Понижение версии запрещено')
    return cur

def local_path(label,path):
    if not path.is_file():
        value=input(label+' · абсолютный путь на этом сервере: ').strip()
        need(value and Path(value).is_absolute(),'Нужен абсолютный путь')
        path=Path(value)
    return str(path.resolve(strict=True))

def materials(a,cfg,cur):
    host=cfg['host']
    need(re.fullmatch('[a-z0-9][a-z0-9.-]*[a-z0-9]',host) and '..' not in host,'Invalid DNS')
    a.reality=a.cert=a.key=None
    same=cur and json.loads((cur/'settings.json').read_bytes())['host']==host
    old=cur/'private/material' if cur else None
    if cfg.get('wire')=='ss2022':
        need(not a.tls_ca,'SS2022 uses AEAD only')
        return
    if cfg.get('reality'):
        path=Path('/root/reality.json')
        if same and not (cur/'chain.pem').exists() and not path.exists():path=old
        a.reality=local_path('Локальный профиль REALITY',path)
        node_agent.validate_local(cfg,host,cfg['port'],ns.reality(json.loads(ns.private(a.reality))))
    else:
        folder=Path('/etc/letsencrypt/live')/host
        chain,key=folder/'fullchain.pem',folder/'privkey.pem'
        if same and not chain.exists() and (cur/'chain.pem').exists():chain,key=cur/'chain.pem',old
        a.cert=local_path('Цепочка TLS',chain)
        a.key=local_path('Закрытый ключ TLS',key)
        ns.private(a.key)
        ns.check_tls(a.cert,a.key,host,a.tls_ca)

def enroll(a,trust):
    pin=platform_pin(platform.system(),platform.machine())
    a.id=str(uuid.UUID(a.id));a.panel=a.panel.rstrip('/')
    need(re.fullmatch(r'https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?',a.panel),'Нужен HTTPS origin')
    cur=existing(ns.BASE,a.panel,a.id,trust)
    if cur:
        if not a.ca and (cur/'panel-ca.pem').exists():a.ca=str(cur/'panel-ca.pem')
        if not a.tls_ca and (cur/'tls-ca.pem').exists():a.tls_ca=str(cur/'tls-ca.pem')
    print('Панель',a.panel,'· ID',a.id,flush=True)
    a.panel=boot.https_origin(a.panel)
    boot.probe(a.panel,a.ca)
    print('DNS, TLS и HTTPS origin подтверждены')
    token=ns.read_token()
    cfg=ns.authenticate(a.panel,a.id,token,a.ca)
    if ns.core_for(cfg)=='hysteria':pin=ns.HY2
    if ns.core_for(cfg)=='sing-box':pin=ns.SING
    print('Адрес узла',ns.core_for(cfg),cfg['host'],cfg['port'],'·','AEAD 2022 TCP+UDP' if cfg.get('wire')=='ss2022' else 'REALITY' if cfg.get('reality') else 'TLS')
    materials(a,cfg,cur)
    a.command='update' if cur else 'install'
    a.version=pin['version'];a.sha256=pin['binary'];a.trust=trust
    binary=obtain(pin,cur)
    meter=obtain(ns.HY2,cur) if pin==ns.SING else None
    fields=dict(core=ns.core_for(cfg),trust=trust,host=cfg['host'],port=cfg['port'],version=a.version,sha256=a.sha256)
    fields['transport']='pq' if cfg.get('wire')=='pq' else 'aead' if cfg.get('wire')=='ss2022' else 'reality' if cfg.get('reality') else 'tls'
    if cur and matches(cur,fields,token,binary):
        files=[(a.reality or a.key,'private/material'),(a.cert,'chain.pem'),(a.ca,'panel-ca.pem'),(a.tls_ca,'tls-ca.pem')]
        if cfg.get('wire')=='ss2022':files=files[1:]
        unchanged=all((Path(src).read_bytes()==(cur/name).read_bytes() if src and (cur/name).exists() else not src and not (cur/name).exists()) for src,name in files)
        if meter:unchanged=unchanged and (cur/'hysteria').is_file() and (cur/'hysteria').read_bytes()==meter
        if unchanged and all((cur/f).read_bytes()==(ns.ROOT/f).read_bytes() for f in ['VERSION','node_setup.py','node_agent.py','hysteria_agent.py','tuic_agent.py']):
            if subprocess.run(['systemctl','is-active','--quiet',ns.UNIT.name]).returncode:ns.restart()
            print('Узел уже установлен. Токен проверен, запуск подтверждён.')
            return
    with tempfile.TemporaryDirectory(dir='/var/tmp') as d:
        a.binary=str(Path(d)/ns.core_for(cfg))
        ns.store(Path(a.binary),binary)
        if meter:
            a.meter=str(Path(d)/'hysteria')
            ns.store(Path(a.meter),meter)
        ns.install(a,(token,cfg))

def generate_local(host,dest=Path('/root/reality.json')):
    need(re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,250}\.[a-z]{2,63}',host) and '..' not in host,'Проверьте SNI')
    ns.generate(dest,host,443)

def main():
    import fcntl
    if len(sys.argv)==3 and sys.argv[1]=='generate':
        need(os.geteuid()==0,'Нужны права root')
        os.umask(0o077)
        return generate_local(sys.argv[2])
    p=argparse.ArgumentParser()
    p.add_argument('panel');p.add_argument('id')
    p.add_argument('--ca');p.add_argument('--tls-ca')
    args=p.parse_args()
    need(os.geteuid()==0 and sys.stdin.isatty(),'Нужен sudo и интерактивный терминал')
    lock=open('/run/hramnode.lock','a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    os.umask(0o022)
    enroll(args,ns.digest((ns.ROOT/'release.pem').read_bytes()))
    print('Состояние · sudo systemctl status hramnode --no-pager')

if __name__=='__main__':
    try:main()
    except FileExistsError:raise SystemExit('Файл уже существует. Проверьте локальный профиль, перезапись отменена.')
    except urllib.error.HTTPError as e:raise SystemExit('HTTP '+str(e.code)+' · проверьте адрес, ID, токен и доступ к репозиторию')
    except urllib.error.URLError:raise SystemExit('Проверьте DNS, HTTPS, доверие к CA и доступ к GitHub')
    except ValueError as e:raise SystemExit(str(e) if type(e)==ValueError else 'Ошибка формата данных')
    except Exception as e:raise SystemExit('Ошибка подключения · '+type(e).__name__+' · проверьте сертификаты и sudo systemctl status hramnode')
