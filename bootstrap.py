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
    need((info.get('ID'),info.get('VERSION_ID')) in [('ubuntu','24.04'),('debian','12')],'Нужна Ubuntu 24.04 или Debian 12')
    need(arch=='x86_64','Поддерживается только x86_64')
def deps():
    need(sys.version_info>=(3,11),'Нужен Python 3.11+')
    import sqlite3,ssl
    for name in ('openssl','systemctl','useradd','userdel','getent','runuser'):
        need(shutil.which(name),'Отсутствует '+name+' · проверьте openssl systemd passwd libc-bin util-linux')
    need(subprocess.check_output(['openssl','version']).startswith(b'OpenSSL 3.'),'Нужен OpenSSL 3')
    need(ssl.create_default_context().get_ca_certs(),'Нужны ca-certificates')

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
    if origin:print('HTTPS ·',origin,'· проверьте свой обратный прокси')
    else:print('На своём ПК замените USER и VPS и выполните ssh -N -L 14183:127.0.0.1:4183 USER@VPS\nОткройте http://127.0.0.1:14183')
    print('Статус · sudo hramctl status    Обновить · sudo hramctl update',flush=True)

def ask(tty,label,default=''):
    print(label,flush=True,end=' ')
    line=tty.readline()
    need(line,'Ввод прерван')
    return line.strip() or default

def node(tty,src,origin):
    panel=origin or ask(tty,'HTTPS-адрес панели')
    need(re.fullmatch(r'https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?',panel),'Нужен HTTPS без пути')
    if (src/'join.sh').is_file():
        ident=ask(tty,'UUID узла')
        ca=ask(tty,'Путь к CA панели или Enter для системного доверия')
        args=['/bin/bash',str(src/'join.sh'),panel,ident]
        if ca:args+=['--ca',ca]
        return subprocess.run(args,cwd=src,stdin=tty,check=True)
    args=[sys.executable,'-EBs','node_setup.py','install','--panel',panel]
    for field,label in [('id','UUID узла'),('binary','Абсолютный путь к Xray'),('version','Версия Xray'),('sha256','Доверенный SHA-256 Xray'),('ca','CA панели или Enter')]:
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
    partial=JOURNAL.exists() and json.loads(JOURNAL.read_bytes())['phase']!='installed'
    if (BASE/'active').exists() and not partial:
        need((CONFIG/'release.pem').read_bytes()==pem,'Установлен другой ключ доверия')
        print('Существующая панель сохранена. Обновление не выполнялось. Для обновления выполните sudo hramctl update.',flush=True)
    else:
        if mode=='2':print('Для подключения узла подготовьте HTTPS-прокси и свободный порт Xray. Шаг узла можно повторить отдельно.')
        origin=ask(tty,'Адрес своего прокси https://host или Enter для доступа по SSH')
        subprocess.run([sys.executable,'-EBs','lifecycle.py','install',str(work/'release.pem'),sha(pem),origin],
                       cwd=src,stdin=tty,check=True)
    diagnose()
    if mode=='2':
        origin=(CONFIG/'origin').read_text().strip()
        print('Создайте узел в панели. Нужны рабочий HTTPS, токен узла и проверенный Xray.')
        node(tty,src,origin)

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
