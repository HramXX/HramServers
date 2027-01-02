"""Embedded by release.py. Trust inputs are literals in the release asset."""
import hashlib,io,json,os,platform,re,shutil,stat,subprocess,sys,tempfile,urllib.request,urllib.parse,zipfile
from pathlib import Path

JOURNAL=Path('/var/lib/.hramservers-install.json')
BASE=Path('/opt/hramservers')
CONFIG=Path('/etc/hramservers')
LIMIT=16*1024**2
REPO='HramXX/HramServers'
def need(ok,message):
    if not ok:raise ValueError(message)

class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,url):
        u=urllib.parse.urlsplit(url)
        need(u.scheme=='https' and u.netloc in ('github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'),'Недоверенное перенаправление')
        return super().redirect_request(req,fp,code,msg,headers,url)

def get(url,limit):
    client=urllib.request.build_opener(urllib.request.ProxyHandler({}),Redirect())
    with client.open(url,timeout=30) as r:
        need(r.status==200,'Ошибка загрузки')
        data=r.read(limit+1)
        need(0<len(data)<=limit,'Превышен размер файла')
        return data

def unpack(data,out):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        items=z.infolist()
        need(0<len(items)<=256 and sum(x.file_size for x in items)<=LIMIT,'Размер архива')
        seen=set()
        for item in items:
            name=item.filename
            need(name==item.orig_filename and name not in seen and
                 all(re.fullmatch('[A-Za-z0-9_.-]+',p) and p not in ('.','..') for p in name.split('/'))
                 and stat.S_IFMT(item.external_attr>>16) in (0,stat.S_IFREG),'Опасная запись архива')
            seen.add(name)
        for x in items:
            path=out/x.filename
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('xb') as f:f.write(z.read(x))

def sha(data):return hashlib.sha256(data).hexdigest()
def verify_signature(work,pem,manifest,sig):
    key=work/'release.pem'
    key.write_bytes(pem)
    (work/'manifest').write_bytes(manifest)
    (work/'sig').write_bytes(sig)
    der=subprocess.check_output(['openssl','pkey','-pubin','-in',str(key),'-outform','DER'])
    need(len(der)==44 and der[:12].hex()=='302a300506032b6570032100','Требуется Ed25519')
    result=subprocess.run(['openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',str(key),
        '-in',str(work/'manifest'),'-sigfile',str(work/'sig')],capture_output=True)
    need(result.returncode==0,'Ошибка подписи Ed25519')

def download(work,version,pem,url):
    manifest=get(url+'manifest.json',4096)
    verify_signature(work,pem,manifest,get(url+'manifest.sig',64))
    m=json.loads(manifest)
    need(m['repo']==REPO and m['format']==1 and m['file']=='panel.zip' and m['version']==version,'Подмена версии')
    size=m['size']
    need(type(size)==int and 0<size<=LIMIT,'Размер пакета')
    package=get(url+'panel.zip',size)
    need(len(package)==size and sha(package)==m['sha256'],'Ошибка размера или SHA-256')
    with zipfile.ZipFile(io.BytesIO(package)) as z:
        need(z.namelist().count('source.zip')==1 and z.getinfo('source.zip').file_size<=LIMIT,'Архив исходников')
        unpack(z.read('source.zip'),work/'src')
        if 'join.sh' in z.namelist():
            need(z.getinfo('join.sh').file_size<1024*1024,'Размер join.sh')
            with (work/'src/join.sh').open('xb') as f:f.write(z.read('join.sh'))
    need((work/'src/VERSION').read_text().strip()==version,'Версия исходников')
    print('Подпись и SHA-256 проверены ·',version,flush=True)

def check_os(info,arch):
    need((info.get('ID'),info.get('VERSION_ID')) in [('ubuntu','24.04'),('debian','12')],'Нужна Ubuntu 24.04 x86_64')
    if info.get('ID')=='debian':print('Debian 12 · экспериментально, чистая установка не проверена')
    need(arch=='x86_64','Поддерживается только x86_64')
def deps():
    need(sys.version_info>=(3,11),'Нужен Python 3.11+')
    import sqlite3,ssl
    for name in ('openssl','systemctl','useradd','userdel','getent','runuser'):
        need(shutil.which(name),'Отсутствует '+name+' · проверьте openssl systemd passwd libc-bin util-linux')
    need(subprocess.check_output(['openssl','version']).startswith(b'OpenSSL 3.'),'Нужен OpenSSL 3')
    need(ssl.create_default_context().get_ca_certs(),'Нужны ca-certificates')

def https_origin(panel):
    u=urllib.parse.urlsplit(panel)
    try:port=u.port
    except ValueError:port=0
    need(re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?',panel) and u.hostname and
         all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',part) for part in u.hostname.split('.')) and
         port!=0,'Нужен HTTPS origin без пути, например https://panel.example.org:8443. Без HTTPS выберите 1 (SSH).')
    return 'https://'+u.hostname+(':'+str(port) if port and port!=443 else '')

def probe(panel,ca=None,*,local=False,preinstall=False,allow_ssh=False):
    import ssl,socket,http.client
    panel=https_origin(panel)
    u=urllib.parse.urlsplit(panel)
    try:
        ctx=ssl.create_default_context(cafile=ca or None)
        conn=http.client.HTTPSConnection(u.hostname,u.port or 443,timeout=6,context=ctx)
        try:
            conn.connect()
            if preinstall:return
            conn.request('GET','/join-ready',headers={'Cache-Control':'no-cache'})
            r=conn.getresponse()
            data=r.read(2049)
            need(r.status==200 and len(data)<=2048 and r.headers.get_content_type()=='application/json',
                 'HTTPS отвечает, но /join-ready не найден. Проверьте server_name, порт и proxy_pass вместо default nginx.')
            info=json.loads(data)
        finally:conn.close()
    except socket.gaierror:raise ValueError('DNS · проверьте A/AAAA домена панели') from None
    except (ssl.SSLError,FileNotFoundError,PermissionError):raise ValueError('TLS · проверьте имя, срок сертификата, цепочку и путь CA') from None
    except (OSError,http.client.HTTPException):raise ValueError('HTTPS · нет связи с панелью. Проверьте порт и прокси.') from None
    except (UnicodeError,json.JSONDecodeError):raise ValueError('Ожидалась панель HramServers, проверьте прокси') from None
    need(isinstance(info,dict) and info.get('service')=='hramservers' and info.get('ready') is True and
         re.fullmatch('[0-9a-f]{32}',str(info.get('instance',''))),'Нужна готовая панель RC.17+ за HTTPS')
    need(allow_ssh or info.get('origin'),'Панель в режиме SSH. Сначала настройте HTTPS через bootstrap.py https.')
    need(info.get('origin')==panel or (allow_ssh and info.get('origin')==''),'Не совпадает HTTPS origin панели')
    if local:
        need(json.loads(get('http://127.0.0.1:4183/join-ready',2048))==info,'Прокси ведёт к другой панели')
    return info

def transition(path,origin,ca,restart):
    need(path.is_file() and not path.is_symlink(),'Проверьте файл origin')
    old=path.read_bytes()
    if origin:probe(origin,ca,local=True,allow_ssh=True)
    if old.decode().strip()==origin:return
    need(not old.strip() or not origin,'Для смены домена сначала вернитесь к SSH')
    def replace(data):
        with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        try:
            os.chmod(f.name,0o644)
            os.replace(f.name,path)
        finally:Path(f.name).unlink(missing_ok=True)
    try:
        replace(origin.encode())
        restart()
        if origin:probe(origin,ca,local=True)
    except BaseException:
        replace(old)
        restart()
        print('Вернули прежний origin. Узел не устанавливался.')
        raise

def configure(origin,ca=None):
    import fcntl,time
    def restart():
        subprocess.run(['systemctl','restart','hramservers.service'],check=True,timeout=45)
        for _ in range(30):
            try:
                if json.loads(get('http://127.0.0.1:4183/healthz',512)).get('ready') is True:return
            except (OSError,ValueError):pass
            time.sleep(.3)
        raise ValueError('Панель не ответила на /healthz')
    with open('/run/hramservers-install.lock','a') as installation,(BASE/'lock').open('a') as lock:
        for file in (installation,lock):fcntl.flock(file,fcntl.LOCK_EX|fcntl.LOCK_NB)
        need(not (BASE/'pending').exists(),'Сначала завершите восстановление панели')
        transition(CONFIG/'origin',https_origin(origin) if origin else '',ca,restart)

def diagnose():
    v=(BASE/'active').read_text().strip()
    need(re.fullmatch('[0-9A-Za-z.-]{1,64}',v),'Некорректная версия')
    print('Установленная версия панели ·',v,flush=True)
    active=True
    for unit in ('hramservers.service','hramservers-update.timer','hramnode.service'):
        status=subprocess.run(['systemctl','is-active',unit],capture_output=True,text=True)
        print(unit,status.stdout.strip() or 'unknown')
        if unit=='hramservers.service':active=status.returncode==0
    print('В случае ошибки · sudo journalctl -u hramservers -n 30',flush=True)
    need(active and json.loads(get('http://127.0.0.1:4183/healthz',512))==dict(version=v,ready=True),
        'Проверьте sudo journalctl -u hramservers -n 30')
    origin=(CONFIG/'origin').read_text().strip()
    if origin:print('Откройте после проверки прокси ·',origin,'· диагностика из исходников · python3 -I bootstrap.py check',origin)
    else:print('Только SSH · адрес VPS в браузере может открыть default nginx. Для узлов нужен HTTPS, см. Сеть.\nНа своём ПК замените USER и VPS и выполните ssh -o ExitOnForwardFailure=yes -N -L 127.0.0.1:14183:127.0.0.1:4183 USER@VPS\nОткройте http://127.0.0.1:14183')
    print('Статус · sudo hramctl status    Обновить · sudo hramctl update',flush=True)

def ask(tty,label,default=''):
    print(label,flush=True,end=' ')
    line=tty.readline()
    need(line,'Ввод прерван')
    return line.strip() or default

def node(tty,src,origin,ca=None):
    panel=origin or ask(tty,'HTTPS-адрес панели')
    panel=https_origin(panel)
    if ca is None:ca=ask(tty,'Путь к CA панели или Enter для системного доверия')
    probe(panel,ca,local=bool(origin))
    print('DNS, TLS и панель проверены. Создайте узел в разделе Сеть → Добавить узел.')
    if (src/'join.sh').is_file():
        ident=ask(tty,'UUID узла')
        args=['/bin/bash',str(src/'join.sh'),panel,ident]
        if ca:args+=['--ca',ca]
        return subprocess.run(args,cwd=src,stdin=tty,check=True)
    args=[sys.executable,'-EBs','node_setup.py','install','--panel',panel]
    if ca:args+=['--ca',ca]
    for field,label in [('id','UUID узла'),('binary','Абсолютный путь к Xray'),('version','Версия Xray'),('sha256','Доверенный SHA-256 Xray')]:
        value=ask(tty,label)
        if value:args+=['--'+field,value]
    kind=ask(tty,'1 · TLS   2 · REALITY')
    need(kind in ('1','2'),'Выберите 1 или 2')
    for field in (['cert','key'] if kind=='1' else ['reality']):
        args+=['--'+field,ask(tty,'Абсолютный путь · '+field)]
    subprocess.run(args,cwd=src,stdin=tty,check=True)
    print('Узел установлен. Проверьте sudo systemctl status hramnode и время синхронизации в панели.')

def install(work,tty,pem,mode):
    src=work/'src'
    if mode in ('2','3') and Path('/opt/hramnode').exists():
        print('Каталог узла уже существует. Установка узла пропущена. Для обновления см. NODE.md.')
        subprocess.run(['systemctl','is-active','hramnode.service'],check=True)
        if mode=='3':return
        mode='1'
    if mode=='3':return node(tty,src,'')
    ca=None
    partial=JOURNAL.exists() and json.loads(JOURNAL.read_bytes())['phase']!='installed'
    if (BASE/'active').exists() and not partial:
        need((CONFIG/'release.pem').read_bytes()==pem,'Установлен другой ключ доверия')
        print('Существующая панель сохранена. Обновление не выполнялось. Для обновления выполните sudo hramctl update.',flush=True)
    else:
        origin=ask(tty,'HTTPS обязателен даже на одном VPS · адрес готового прокси' if mode=='2' else 'Enter · только SSH (рекомендуется) или адрес готового HTTPS-прокси')
        if origin or mode=='2':
            origin=https_origin(origin)
            ca=ask(tty,'CA панели или Enter для системного доверия')
            probe(origin,ca,preinstall=True)
        subprocess.run([sys.executable,'-EBs','lifecycle.py','install',str(work/'release.pem'),sha(pem),''],
                       cwd=src,stdin=tty,check=True,env=dict(os.environ,HRAM_BOOTSTRAP_CHILD='1'))
        if origin:
            try:configure(origin,ca)
            except Exception:
                print('HTTPS не подтверждён. Узел не создан. Проверьте режим доступа через status.')
                diagnose()
                raise
    diagnose()
    if mode=='2':
        origin=(CONFIG/'origin').read_text().strip()
        need(origin,'Установлена SSH-панель. Сначала настройте HTTPS по инструкции в разделе Сеть, затем повторите. Узел не создан.')
        node(tty,src,origin,ca)

def main(version,pem,url):
    args=sys.argv[1:]
    need(args in ([],['verify'],['status']),'Допустимы verify или status')
    if args!=['verify']:
        need(sys.platform=='linux' and os.geteuid()==0,'Запустите через sudo на Linux')
        check_os(platform.freedesktop_os_release(),platform.machine())
        need(Path('/run/systemd/system').is_dir(),'Требуется systemd')
        deps()
        if args:return diagnose()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir='/var/tmp' if not args else None) as d:
        work=Path(d).resolve()
        download(work,version,pem,url)
        if args:return
        interactive(work,pem)

def interactive(work,pem):
    print('Предрелиз · официального релиза пока нет · https://github.com/HramXX/HramServers/releases')
    print('1 · вход через SSH без домена. Для 2 и 3 нужен готовый HTTPS-прокси с доверенным сертификатом.')
    with open('/dev/tty',encoding='utf-8') as tty:
        mode=ask(tty,'1 · Панель [Enter]   2 · Панель и локальный узел   3 · Присоединить узел','1')
        need(mode in ('1','2','3'),'Неизвестный вариант')
        install(work,tty,pem,mode)

def entry(*args):
    try:main(*args)
    except subprocess.CalledProcessError as e:raise SystemExit('Команда завершилась с ошибкой. Проверьте вывод выше и состояние служб перед повтором.')
    except FileNotFoundError as e:raise SystemExit('Проверьте наличие панели, файлов и зависимостей.')
    except OSError as e:raise SystemExit('Проверьте доступ к релизу, права, место на диске и интерактивный терминал.')
    except ValueError as e:raise SystemExit(str(e))
    except Exception as e:raise SystemExit('Установка прервана · '+type(e).__name__+' · проверьте терминал, зависимости и доступ к релизу')

def proxy_example(origin,cert,key,ca=None):
    u=urllib.parse.urlsplit(https_origin(origin))
    need(u.port and 1024<=u.port<=65535 and u.port!=4183,'Выберите выделенный порт от 1024, кроме 4183')
    need('.' in u.hostname and not u.hostname.replace('.','').isdigit(),'Укажите домен')
    for path in (cert,key):
        need(Path(path).is_absolute() and re.fullmatch(r'/[a-zA-Z0-9_./-]+',Path(path).as_posix()[len(Path(path).drive):]) and '..' not in Path(path).parts,'Нужен абсолютный путь к PEM')
    import ssl,socket
    for ip in ('127.0.0.1','0.0.0.0'):
        with socket.socket() as port:port.bind((ip,u.port))
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert,key,password='')
    subprocess.run(['openssl','x509','-in',cert,'-noout','-checkend','0'],check=True,stdout=subprocess.DEVNULL)
    subprocess.run(['openssl','verify',*(['-CAfile',ca] if ca else []),'-purpose','sslserver','-verify_hostname',u.hostname,'-untrusted',cert,cert],check=True,stdout=subprocess.DEVNULL)
    print(f"""pid nginx.pid;
error_log stderr crit;
events {{}}
http {{
    access_log off;
    client_body_temp_path client_body;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    uwsgi_temp_path uwsgi;
    scgi_temp_path scgi;
    server {{
        listen {u.port} ssl;
        server_name {u.hostname};
        ssl_certificate {cert};
        ssl_certificate_key {key};
        ssl_protocols TLSv1.2 TLSv1.3;
        if ($host != {u.hostname}) {{ return 421; }}
        location / {{
            proxy_pass http://127.0.0.1:4183;
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-Proto https;
            proxy_cache off;
        }}
    }}
}}""")

# Only standalone source checkout. Embedded installers read Python from stdin.
if __name__=='__main__' and globals().get('__file__','').endswith('bootstrap.py'):
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['proxy','https','check','ssh'])
    parser.add_argument('params',nargs='*')
    parser.add_argument('--ca')
    a=parser.parse_args()
    try:
        need(len(a.params)==dict(proxy=3,https=1,check=1,ssh=0)[a.action],'Проверьте параметры по README.md')
        if a.action=='proxy':proxy_example(*a.params,ca=a.ca)
        elif a.action=='check':
            probe(a.params[0],a.ca)
            print('DNS, TLS и origin панели проверены')
        else:
            need(sys.platform=='linux' and os.geteuid()==0,'Нужен sudo на Linux')
            configure(a.params[0] if a.params else '',a.ca)
            diagnose()
    except (OSError,ValueError,subprocess.SubprocessError) as e:raise SystemExit(str(e))

def join_entry(pem,payload,signature):
    import base64
    os.umask(0o077)
    verify=sys.argv[1:]==['verify']
    try:
        if not verify:
            need(sys.platform=='linux' and os.geteuid()==0,'Требуется sudo и Linux')
            check_os(platform.freedesktop_os_release(),platform.machine())
            need(Path('/run/systemd/system').is_dir(),'Требуется systemd')
            deps()
        with tempfile.TemporaryDirectory(dir=None if verify else '/var/tmp') as d:
            work=Path(d).resolve()
            data=base64.b64decode(payload,validate=True)
            verify_signature(work,pem,data,base64.b64decode(signature,validate=True))
            unpack(data,work)
            print('Ed25519 OK · SHA-256 PEM',sha(pem),flush=True)
            if verify:return
            with open('/dev/tty') as tty:
                child=subprocess.run([sys.executable,'-EBs','node_join.py',*sys.argv[1:]],cwd=work,stdin=tty)
                raise SystemExit(child.returncode)
    except ValueError as e:raise SystemExit(str(e))
    except Exception as e:raise SystemExit('Проверьте подпись, терминал и зависимости · '+type(e).__name__)
