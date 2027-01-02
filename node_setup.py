"""HramServers dedicated node lifecycle. No remote shell or package downloads."""
import urllib.error,argparse,base64,getpass,hashlib,json,os,re,secrets,shutil,socket,ssl,subprocess,sys,tempfile,time,uuid
from pathlib import Path
import node_agent

ROOT=Path(__file__).resolve().parent
BASE=Path('/opt/hramnode')
DATA=Path('/var/lib/hramnode')
UNIT=Path('/etc/systemd/system/hramnode.service')
USER='hramnode'
HY2=dict(core='hysteria',version='2.14.2',size=25415840,binary='32c9acba1ac1f4b86b1d9b89934a0748064226cab228f06e351db62561f4d359')
SING=dict(core='sing-box',version='1.14.13',size=30331619,length=73498853,
          archive='330664c1c5e10594ca2800a92365459afff3edaf1fae23d8231704f9c136bdb6',
          binary='c6b9612fd7c51d0933604ed0d02c063bba9fa98e6cac665a82f64d5424b26751')
def core_for(cfg):
    if cfg.get('wire') in ('tuic','anytls'):return 'sing-box'
    return 'hysteria' if cfg.get('wire')=='hy2' else 'xray'
def need(condition,message):
    if not condition:raise ValueError(message)
def run(*args,**kw):
    return subprocess.run(args,check=True,timeout=115,**kw)
def private(path):
    path=Path(path)
    need(path.is_file() and not path.is_symlink(),'Use a regular private file')
    if os.name=='posix':need(not (path.stat().st_mode & 0o077),'Private file permissions must be 0600 or stricter')
    return path.read_bytes()
def store(path,body,mode=0o600):
    with path.open('xb') as f:
        os.chmod(path,mode)
        f.write(body);f.flush();os.fsync(f.fileno())
def digest(data):
    return hashlib.sha256(data).hexdigest()
def verify(data,sha,version):
    need(re.fullmatch(r'\d+\.\d+\.\d+',version),'Invalid core version')
    need(len(data)>0 and re.fullmatch('[0-9a-fA-F]{64}',sha) and secrets.compare_digest(digest(data),sha.lower()),'Core SHA256 mismatch')
def check_binary(path,sha,version,core="xray"):
    verify(path.read_bytes(),sha,version)
    if core=='sing-box':
        if sys.platform=='linux':need(sha==SING['binary'] and version==SING['version'],'Unexpected sing-box pin')
        output=run(str(path),'version',capture_output=True).stdout
        need(output.splitlines()[0].split()==[b'sing-box',b'version',version.encode()] and b'with_quic' in output,'Unexpected sing-box version')
        return
    if core=='hysteria':
        if sys.platform=='linux':need(sha==HY2['binary'] and version==HY2['version'],'Unexpected Hysteria pin')
        output=run(str(path),'version',capture_output=True).stdout
        need(any(l.split()==[b'Version:',b'v'+version.encode()] for l in output.splitlines()),'Unexpected Hysteria version')
        return
    line=run(str(path),'version',capture_output=True).stdout.splitlines()[0].split()
    need(line[:2]==[b'Xray',version.encode()],'Unexpected Xray version')
def check_tls(cert,key,host,ca=None):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert),str(key),password=lambda:'')
    args=['openssl','verify','-purpose','sslserver','-verify_hostname',host]
    if ca:args+=['-CAfile',str(ca)]
    run(*args,'-untrusted',str(cert),str(cert),capture_output=True)
def b64(b):return base64.urlsafe_b64encode(b).decode().rstrip('=')
def pair(raw):
    need(len(raw)==32,'Invalid key length')
    der=bytes.fromhex('302e020100300506032b656e04220420')+raw
    out=run('openssl','pkey','-inform','DER','-pubout','-outform','DER',input=der,capture_output=True)
    return b64(out.stdout[-32:])
def reality(data):
    need(set(data)=={'sni','pub','sid','private','target'},'Invalid REALITY fields')
    need(re.fullmatch(r'[a-z0-9.-]+',data['sni']) and '.' in data['sni'],'Invalid SNI')
    need(re.fullmatch('[0-9a-f]{16}',data['sid']),'Invalid short ID')
    need(re.fullmatch('[a-zA-Z0-9_-]{43}',data['private']),'Invalid local key')
    need(pair(base64.urlsafe_b64decode(data['private']+'='))==data['pub'],'Public key mismatch')
    domain,sep,port=data['target'].rpartition(':')
    need(sep and domain==data['sni'] and port.isdigit() and 1<=int(port)<=65535,'Target must match SNI')
    return data
def generate(path,sni,port):
    raw=secrets.token_bytes(32)
    data=reality(dict(sni=sni,private=b64(raw),pub=pair(raw),sid=secrets.token_hex(8),target=sni+':'+str(port)))
    store(Path(path),json.dumps(data).encode())
    print(json.dumps({k:data[k] for k in ('sni','pub','sid')}))
def authenticate(panel,ident,token,ca=None):
    need(re.fullmatch('[A-Za-z0-9_-]{43}',token),'Malformed token')
    client=node_agent.Client(panel,ident,token,ca)
    cfg=client.config()
    need(re.fullmatch('[a-z0-9.-]+',cfg.get('host','')) and '.' in cfg['host'],'Panel rc.4 or newer required')
    return cfg
def pq_pin(core,version,sha):
    expected=('c23874c287c218c3371bb115a9e95d30fa722725899b7e1e11b3fcf3006b9a40' if os.name=='nt' else 'ef3092f3fd22a027102a4bada7119a5e4741f8eccc3f182be44d30490cb8d956')
    need(core=='xray' and version=='26.12.31' and sha==expected,'PQ core pin mismatch')

def serve():
    cfg=json.loads((ROOT/'settings.json').read_bytes())
    creds=Path(os.environ['CREDENTIALS_DIRECTORY'])
    core=cfg.get('core','xray')
    need(core in ('xray','hysteria','sing-box'),'Unknown core')
    binary=ROOT/(core+'.exe' if os.name=='nt' else core)
    if cfg['transport']=='pq':pq_pin(core,cfg['version'],cfg['sha256'])
    check_binary(binary,cfg['sha256'],cfg['version'],core)
    mat=creds/'material'
    args=['node_agent.py','--panel',cfg['panel'],'--id',cfg['id'],'--token-file',str(creds/'token'),'--xray',str(binary),'--state',str(DATA),'--host',cfg['host'],'--port',str(cfg['port']),'--version',cfg['version']]
    args+=['--core',core]
    if core=='sing-box':
        meter=ROOT/('hysteria.exe' if os.name=='nt' else 'hysteria')
        check_binary(meter,HY2['binary'],HY2['version'],'hysteria')
        args+=['--meter',str(meter)]
        if (ROOT/'tls-ca.pem').exists():args+=['--local-ca',str(ROOT/'tls-ca.pem')]
    if (ROOT/'panel-ca.pem').exists():args+=['--ca',str(ROOT/'panel-ca.pem')]
    if cfg['transport']=='pq':
        args+=['--pq']
    if cfg['transport']=='aead':args+=['--ss2022']
    elif cfg['transport']=='reality':
        reality(json.loads(mat.read_bytes()))
        args+=['--reality-file',str(mat)]
    else:
        cert=ROOT/'chain.pem'
        check_tls(cert,mat,cfg['host'],ROOT/'tls-ca.pem' if (ROOT/'tls-ca.pem').exists() else None)
        args+=['--cert',str(cert),'--key',str(mat)]
    sys.argv=args
    node_agent.main()

def flip(base,name):
    need(re.fullmatch('v-[a-f0-9]{20}',name) and (base/name).is_dir() and not (base/name).is_symlink(),'Invalid release')
    tmp=base/('.next-'+secrets.token_hex(8))
    tmp.symlink_to(name,target_is_directory=True)
    os.replace(tmp,base/'current')
def restart():
    run('systemctl','reset-failed',UNIT.name,capture_output=True) if subprocess.run(['systemctl','is-failed','--quiet',UNIT.name]).returncode==0 else None
    run('systemctl','restart',UNIT.name)
    run('systemctl','is-active','--quiet',UNIT.name)
def switch(base,new,old,activate=restart,pointer=flip):
    marker=base/'pending'
    store(marker,old.encode())
    try:
        pointer(base,new)
        activate()
    except BaseException:
        if old:
            pointer(base,old)
            activate()
        else:run('systemctl','stop',UNIT.name)
        marker.unlink()
        raise
    marker.unlink()
def fresh(paths):
    for p in paths:need(not os.path.lexists(p),'Existing installation or conflict: '+str(p))
def ownership():
    import pwd
    for p in (BASE,DATA,UNIT):
        need(p.exists() and not p.is_symlink(),'Missing or replaced node path')
    record=json.loads((BASE/'installed.json').read_bytes())
    user=pwd.getpwnam(USER)
    need(user.pw_gecos==record['owner'] and user.pw_uid==DATA.stat().st_uid and user.pw_dir==str(DATA),'Unexpected service account')
    need(digest(UNIT.read_bytes())==record['unit'],'Service file changed')
    need(BASE.stat().st_uid==0 and not BASE.stat().st_mode & 0o022,'Unsafe installation directory')
    return record
def remove():
    ownership()
    suffix='.removed-'+secrets.token_hex(10)
    paths=[UNIT,BASE,DATA]
    fresh([p.with_name(p.name+suffix) for p in paths])
    run('systemctl','disable','--now',UNIT.name)
    run('systemctl','stop',UNIT.name)
    for p in paths:
        if p!=UNIT:os.chown(p,0,0);p.chmod(0o700)
        p.rename(p.with_name(p.name+suffix))
    run('systemctl','daemon-reload')
    run('userdel',USER)
    print('Node archived',suffix)
def stage(dest,args,token,cfg,binary,material):
    dest.mkdir(mode=0o755)
    secret=dest/'private';secret.mkdir(mode=0o700)
    store(secret/'token',token.encode())
    store(secret/'material',material)
    store(dest/core_for(cfg),binary,0o755)
    if core_for(cfg)=='sing-box':
        need(bool(args.meter),'Provide --meter for sing-box')
        body=Path(args.meter).read_bytes()
        need(len(body)==HY2['size'] and digest(body)==HY2['binary'],'Hysteria meter mismatch')
        store(dest/'hysteria',body,0o755)
    for name in ('node_setup.py','node_agent.py','hysteria_agent.py','tuic_agent.py','LICENSE','THIRD_PARTY.txt','VERSION'):
        store(dest/name,(ROOT/name).read_bytes(),0o644)
    for src,name in [(args.ca,'panel-ca.pem'),(args.cert,'chain.pem'),(args.tls_ca,'tls-ca.pem')]:
        if src:
            content=Path(src).read_bytes()
            need(b'PRIVATE KEY' not in content and b'BEGIN CERTIFICATE' in content,'Public certificate required')
            store(dest/name,content,0o644)
    settings=dict(core=core_for(cfg),panel=args.panel,id=args.id,port=cfg['port'],host=cfg['host'],version=args.version,sha256=args.sha256,transport='pq' if cfg.get('wire')=='pq' else 'aead' if cfg.get('wire')=='ss2022' else 'reality' if args.reality else 'tls')
    if getattr(args,'trust',None):settings['trust']=args.trust
    store(dest/'settings.json',json.dumps(settings).encode(),0o644)
def read_token():
    import warnings
    need(sys.stdin.isatty(),'Interactive terminal required')
    with warnings.catch_warnings():
        warnings.simplefilter('error',getpass.GetPassWarning)
        return getpass.getpass('Токен узла (скрытый ввод): ').strip()

def install(a,auth=None):
    import pwd,grp
    first=a.command=='install'
    if first:
        fresh([BASE,DATA,UNIT])
        for lookup in (pwd.getpwnam,grp.getgrnam):
            try:lookup(USER)
            except KeyError:continue
            raise ValueError('Service account conflict')
        need(subprocess.run(['systemctl','show','-p','LoadState','--value',UNIT.name],capture_output=True,text=True).stdout.strip()=='not-found','Service already present')
    else:
        ownership()
        need(not (BASE/'pending').exists(),'Run recover first')
    binary=Path(a.binary).read_bytes()
    verify(binary,a.sha256,a.version)

    need(sys.stdin.isatty(),'Interactive terminal required')
    if auth is None:
        import bootstrap
        a.panel=bootstrap.https_origin(a.panel)
        try:bootstrap.probe(a.panel,a.ca)
        except ValueError as err:raise SystemExit(str(err))
        token=read_token()
        cfg=authenticate(a.panel,a.id,token,a.ca)
    else:token,cfg=auth
    if cfg.get('wire')=='pq':pq_pin(core_for(cfg),a.version,a.sha256)
    ss=cfg.get('wire')=='ss2022'
    if ss:
        need(not (a.reality or a.cert or a.key or a.tls_ca or getattr(a,'meter',None)),'SS2022 uses AEAD only')
        if first:
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                try:sock.bind(('0.0.0.0',cfg['port']))
                except OSError:raise SystemExit('UDP-порт занят') from None
    else:need(bool(a.reality)!=bool(a.cert and a.key) and (not a.reality or not (a.key or a.cert or a.tls_ca)),'Choose either TLS certificate and key, or REALITY file')
    if core_for(cfg) in ('hysteria','sing-box'):
        pin=SING if core_for(cfg)=='sing-box' else HY2
        need(a.sha256==pin['binary'] and a.version==pin['version'] and len(binary)==pin.get('length',pin['size']),'Unexpected core pin')
        if first and cfg.get('wire')!='anytls':
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                try:sock.bind(('0.0.0.0',cfg['port']))
                except OSError:raise SystemExit('UDP-порт занят. Проверьте ss -lunp.') from None
    if first and cfg.get('wire') not in ('hy2','tuic'):
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            try:sock.bind(('0.0.0.0',cfg['port']));sock.listen()
            except OSError:raise SystemExit('Не удалось занять TCP-порт узла. Проверьте ss -ltnp.') from None
    material=b'aead' if ss else private(a.reality or a.key)
    local=reality(json.loads(material)) if a.reality else None
    node_agent.validate_local(cfg,cfg['host'],cfg['port'],local)
    if not ss and not local:check_tls(a.cert,a.key,cfg['host'],a.tls_ca)
    unit=(ROOT/'linux/hramnode.service').read_bytes()
    name='v-'+secrets.token_hex(10)
    old='' if first else os.readlink(BASE/'current')
    if old:need(re.fullmatch('v-[a-f0-9]{20}',old),'Unexpected active release')
    owner='hram-'+secrets.token_hex(10)
    created=[];account=False;loaded=False
    try:
        if first:
            BASE.mkdir();created.append(BASE)
            DATA.mkdir(mode=0o700);created.append(DATA)
            run('useradd','--system','--user-group','--comment',owner,'--home-dir',str(DATA),'--no-create-home','--shell','/usr/sbin/nologin',USER)
            account=True
            shutil.chown(DATA,USER,USER)
            store(BASE/'installed.json',json.dumps(dict(owner=owner,unit=digest(unit))).encode())
        stage(BASE/name,a,token,cfg,binary,material)
        if first:
            store(UNIT,unit,0o644);created.append(UNIT)
            run('systemctl','daemon-reload');loaded=True
            run('systemctl','enable',UNIT.name)
        switch(BASE,name,old)
    except BaseException:
        if first:
            if loaded:run('systemctl','disable','--now',UNIT.name)
            for p in reversed(created):
                if p.is_dir():os.chown(p,0,0);p.chmod(0o700)
                p.rename(p.with_name(p.name+'.failed-'+owner))
            if loaded:run('systemctl','daemon-reload')
            if account:run('userdel',USER)
        raise
    print('Verified agent report',cfg['host'],cfg['port'],a.version)

def main():
    os.umask(0o022)
    parser=argparse.ArgumentParser()
    sub=parser.add_subparsers(dest='command',required=True)
    gen=sub.add_parser('generate')
    gen.add_argument('file');gen.add_argument('sni');gen.add_argument('--port',type=int,default=443)
    for op in ('install','update'):
        p=sub.add_parser(op)
        for arg in ('panel','id','version','sha256','binary'):p.add_argument('--'+arg,required=True)
        for arg in ('cert','key','ca','tls-ca','reality','meter'):p.add_argument('--'+arg)
    for op in ('remove','recover','serve'):sub.add_parser(op)
    a=parser.parse_args()
    if a.command=='generate':return generate(a.file,a.sni,a.port)
    if a.command=='serve':return serve()
    import fcntl
    need(os.geteuid()==0 and sys.version_info>=(3,11) and Path('/run/systemd/system').is_dir(),'Linux systemd and sudo required')
    lock=open('/run/hramnode.lock','a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    if a.command=='remove':return remove()
    if a.command=='recover':
        ownership()
        marker=BASE/'pending'
        if marker.exists():
            old=marker.read_text()
            if old:flip(BASE,old)
            restart();marker.unlink()
        return
    install(a)

if __name__=='__main__':
    try:main()
    except Exception as e:
        if type(e)==ValueError and not isinstance(e,json.JSONDecodeError) and str(e) in ('Core SHA256 mismatch','Unexpected Xray version','Unexpected Hysteria pin','Unexpected Hysteria version','Unexpected core pin','Hysteria meter mismatch','Provide --meter for sing-box','Malformed token','Private file permissions must be 0600 or stricter','Public key mismatch','HTTPS panel URL required','Endpoint mismatch','Profile mismatch','REALITY mismatch','Absolute path required','Run recover first','Unexpected service account','Service file changed'):
            raise SystemExit(str(e))
        if isinstance(e,urllib.error.HTTPError):raise SystemExit('Panel HTTP '+str(e.code))
        raise SystemExit('Node operation failed: '+type(e).__name__)
