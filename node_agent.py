"""Dedicated multi-core node agent for HramServers. Owns only a separate child process."""
import ssl,argparse, hashlib, json, os, re, socket, subprocess, tempfile, time, urllib.error, urllib.parse, urllib.request, uuid
from pathlib import Path
def configure_reality(cfg,remote,local):
    if not remote or not local or remote!={k:local[k] for k in ('sni','pub','sid')}:raise ValueError('Local REALITY profile mismatch')
    stream=cfg['inbounds'][0]['streamSettings']
    stream.pop('tlsSettings',None)
    stream.update(security='reality',realitySettings=dict(target=local['target'],serverNames=[local['sni']],privateKey=local['private'],shortIds=[local['sid']]))

def validate_remote(payload):
    if not isinstance(payload,dict) or type(payload.get('port')) is not int or not 1<=payload['port']<=65535 or type(payload.get('enabled')) is not bool:raise ValueError('invalid configuration')
    users=payload.get('users')
    if not isinstance(users,list) or len(users)>100000:raise ValueError('invalid users')
    ss=payload.get('wire')=='ss2022'
    if ss:
        keys=[payload.get('master')]+[u['id'] for u in users]
        if any(not isinstance(v,str) or not re.fullmatch('[a-zA-Z0-9+/]{21}[AQgw]==',v) for v in keys) or len(set(keys))!=len(keys):raise ValueError('Invalid SS2022 keys')
    for u in users:
        if (not ss and str(uuid.UUID(u['id']))!=u['id']) or str(uuid.UUID(u['customer']))!=u['customer'] or type(u.get('expires')) is not int:raise ValueError('invalid credential')
    raw={k:payload[k] for k in ('port','enabled','users')}
    if 'wire' in payload:
        if payload['wire'] not in ('vision','grpc','xhttp','trojan','vmess','hy2','tuic','anytls','ss2022','pq'):raise ValueError('Invalid profile')
        if payload['wire']=='trojan' and not payload.get('reality') or payload['wire'] in ('vmess','hy2','tuic','anytls','ss2022','pq') and 'reality' in payload:raise ValueError('Invalid transport')
        if payload['wire']=='tuic' and any(not re.fullmatch('[A-Za-z0-9_-]{43}',u.get('password','')) for u in users):raise ValueError('Invalid TUIC account')
        if ss:raw['master']=payload['master']
        raw['wire']=payload['wire']
    if 'reality' in payload:raw['reality']=payload['reality']
    if payload.get('revision')!=hashlib.sha256(json.dumps(raw,sort_keys=True).encode()).hexdigest():raise ValueError('revision mismatch')
    return payload
def local_pq(binary,directory,token):
    # Keep the seed local and bind its lifetime to the enrollment token.
    directory=Path(directory)
    path=directory/'pq.json'
    tag=hashlib.sha256(token.encode()).hexdigest()
    def valid(pair):
        return (re.fullmatch('[A-Za-z0-9_-]{86}',pair.get('seed','')) and
                re.fullmatch('[A-Za-z0-9_-]{1579}',pair.get('client','')))
    if path.is_symlink():raise ValueError('Unsafe PQ file')
    if path.exists():
        if os.name=='posix' and path.stat().st_mode&0o077:raise ValueError('Unsafe PQ permissions')
        pair=json.loads(path.read_bytes())
        if not valid(pair):raise ValueError('Invalid PQ file')
        if pair['tag']==tag:return pair
    result=subprocess.run([str(binary),'mlkem768'],capture_output=True,timeout=10,check=True)
    fields=dict(line.split(': ',1) for line in result.stdout.decode().splitlines() if ': ' in line)
    pair=dict(seed=fields['Seed'],client=fields['Client'],tag=tag)
    if not valid(pair):raise ValueError('Unexpected ML-KEM output')
    fd,tmp=tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd,'w') as f:json.dump(pair,f);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:Path(tmp).unlink(missing_ok=True)
    return pair

def render_config(p,cert,key,stamp,listen='0.0.0.0',pq=None):
    live=[{'id':u['id'],'email':u['customer'],'level':0} for u in p['users'] if u['expires']>stamp] if p['enabled'] else []
    wire=p.get('wire','tcp')
    if wire=='ss2022':
        if cert or key or p.get('reality'):raise ValueError('SS2022 uses AEAD')
        for u in live:u['password']=u.pop('id')
        settings=dict(network='tcp,udp',method='2022-blake3-aes-128-gcm',password=p['master'],clients=live)
        return dict(log=dict(loglevel='none'),inbounds=[dict(tag='hram-ss',listen=listen,port=p['port'],protocol='shadowsocks',settings=settings)],outbounds=[dict(tag='direct',protocol='freedom')])
    if wire not in ('tcp','vision','grpc','xhttp','trojan','vmess','pq'):raise ValueError('Invalid profile')
    if wire=='vision':
        for user in live:user['flow']='xtls-rprx-vision'
    cfg={'log':{'loglevel':'warning'},'inbounds':[{'tag':'hram-vless','listen':listen,'port':p['port'],'protocol':'vless','settings':{'users':live,'decryption':'none'},'streamSettings':{'network':'raw','security':'tls','tlsSettings':{'minVersion':'1.2','certificates':[{'certificateFile':str(cert),'keyFile':str(key)}]}}}],'outbounds':[{'tag':'direct','protocol':'freedom'}]}
    stream=cfg['inbounds'][0]['streamSettings']
    if wire=='pq':
        if p.get('reality') or not cert or not key or not re.fullmatch('[A-Za-z0-9_-]{86}',pq or ''):raise ValueError('PQ requires local key and TLS')
        cfg['inbounds'][0]['settings']['decryption']='mlkem768x25519plus.native.0s.'+pq
        cfg['log']['loglevel']='none'
    if wire in ('vmess','trojan'):
        if (wire=='trojan')!=bool(p.get('reality')):raise ValueError('Invalid transport')
        if wire=='trojan':
            for user in live:user['password']=user.pop('id')
        cfg['inbounds'][0].update(tag='hram-'+wire,protocol=wire,settings=dict(users=live))
    if wire in ('grpc','xhttp'):
        stream['network']=wire
        stream['tlsSettings']['alpn']=['h2']
        if wire=='grpc':stream['grpcSettings']={'serviceName':'hram','multiMode':False}
        else:stream['xhttpSettings']={'path':'/hram','mode':'stream-one'}
    return cfg

class RejectRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):raise ValueError('Panel redirects are forbidden')

class Client:
    def __init__(self,url,ident,token,ca=None):
        u=urllib.parse.urlsplit(url)
        if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ('','/'):raise ValueError('HTTPS panel URL required')
        context=ssl.create_default_context(cafile=ca)
        context.minimum_version=ssl.TLSVersion.TLSv1_2
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),RejectRedirect(),urllib.request.HTTPSHandler(context=context))
        self.runtime='unknown';self.version=''
        self.url=url.rstrip('/')+'/api/node/'+str(uuid.UUID(ident));self.token=token
    def request(self,path,data=None):
        headers={'Authorization':'Bearer '+self.token,'X-Hram-Profiles':'1','X-Hram-Protocols':'1','X-Hram-Hysteria':'2','X-Hram-TUIC':'5','X-Hram-AnyTLS':'1','X-Hram-SS2022':'1','X-Hram-PQ':'1'}
        raw=None
        if data is not None:headers['Content-Type']='application/json';raw=json.dumps(data).encode()
        with self.opener.open(urllib.request.Request(self.url+'/'+path,data=raw,headers=headers),timeout=10) as r:
            return json.loads(r.read(16*1024*1024))
    def config(self):return validate_remote(self.request('config'))
    def report(self,revision,error,traffic=None):return self.request('report',{**({'pq':self.pq} if getattr(self,'pq',None) else {}),'revision':revision,'error':error[:400],'traffic':traffic or [],'runtime':self.runtime,'binary':self.version})
class Runner:
    def __init__(self,binary,cert,key,directory,listen="0.0.0.0",log=None):
        self.reality=None;self.ss=False;self.fault=False
        self.binary=str(Path(binary).resolve());self.cert=Path(cert).resolve() if cert else None;self.key=Path(key).resolve() if key else None;self.directory=Path(directory).resolve()
        self.directory.mkdir(mode=0o700,parents=True,exist_ok=True)
        if (cert or key) and (not self.cert or not self.key or not self.cert.is_file() or not self.key.is_file()):raise ValueError('TLS certificate or key missing')
        self.proc=None;self.signature='';self.configfile=None;self.listen=listen;self.log=log;self.run_id=None;self.stats_port=None
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));self.stats_port=sock.getsockname()[1]
        self.pending={}
        self.pending_file=self.directory/'pending-traffic.json'
        if self.pending_file.exists():
            for item in json.loads(self.pending_file.read_text()):self.pending[(item['run'],item['customer'])]=item
    def persist(self):
        fd,tmp=tempfile.mkstemp(prefix='traffic-',dir=self.directory)
        try:
            with os.fdopen(fd,'w') as f:json.dump(list(self.pending.values()),f);f.flush();os.fsync(f.fileno())
            os.replace(tmp,self.pending_file)
        finally:Path(tmp).unlink(missing_ok=True)
    def collect(self):
        if not self.proc or self.proc.poll() is not None or not self.run_id:return
        try:
            r=subprocess.run([self.binary,'api','statsquery','--server=127.0.0.1:'+str(self.stats_port),'-pattern','user>>>'],capture_output=True,timeout=5,check=True)
            data=json.loads(r.stdout)
            if self.ss and (not isinstance(data,dict) or set(data)-{'stat'}):raise ValueError('Invalid stats')
            for x in data.get('stat',[]):
                m=re.fullmatch(r'user>>>([a-f0-9-]{36})>>>traffic>>>(uplink|downlink)',x.get('name',''))
                if self.ss and (not m or int(x.get('value',0))<0):raise ValueError('Invalid stats')
                if not m:continue
                k=(self.run_id,m[1]);item=self.pending.setdefault(k,{'run':self.run_id,'customer':m[1],'up':0,'down':0})
                direction='up' if m[2]=='uplink' else 'down';item[direction]=max(item[direction],int(x.get('value',0)))
            if self.pending:self.persist()
        except (OSError,ValueError,subprocess.SubprocessError,TypeError,AttributeError):
            if self.ss:self.fault=True
    def flush(self,client,revision,error):
        self.collect()
        if self.fault:
            self.stop()
            raise RuntimeError('SS2022 statistics unavailable')
        items=list(self.pending.values())
        if not items:client.report(revision,error);return
        for i in range(0,len(items),300):
            batch=items[i:i+300];client.report(revision,error,batch)
            for item in batch:self.pending.pop((item['run'],item['customer']),None)
            self.persist()
    def stop(self):
        self.collect()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:self.proc.kill();self.proc.wait(timeout=5)
        self.proc=None;self.signature=''
        if self.configfile:self.configfile.unlink(missing_ok=True);self.configfile=None
    def apply(self,p,check_only=False):
        stamp=int(time.time())
        if not check_only and (not p['enabled'] or not any(u['expires']>stamp for u in p['users'])):
            self.stop();return
        cfg=render_config(p,self.cert,self.key,stamp,self.listen,*([self.pq] if p.get('wire')=='pq' else []))
        if 'reality' in p or self.reality:
            try:configure_reality(cfg,p.get('reality'),self.reality)
            except Exception:
                self.stop()
                raise
        cfg['api']={'tag':'stats','listen':'127.0.0.1:'+str(self.stats_port),'services':['StatsService']};cfg['stats']={};cfg['policy']={'levels':{'0':{'statsUserUplink':True,'statsUserDownlink':True}}}
        if self.log and p.get('wire') not in ('ss2022','pq'):cfg['log']['loglevel']='debug'
        data=json.dumps(cfg,sort_keys=True).encode();sig=hashlib.sha256(data).hexdigest()
        if sig==self.signature and self.proc and self.proc.poll() is None:return
        fd,path=tempfile.mkstemp(prefix='hram-',suffix='.json',dir=self.directory);path=Path(path)
        try:
            with os.fdopen(fd,'wb') as f:f.write(data)
            checked=subprocess.run([self.binary,'run','-test','-config',str(path)],capture_output=True,timeout=20)
            if checked.returncode:raise RuntimeError('Xray configuration rejected (check local version and certificate)')
            if check_only:return
            self.stop()
            if self.fault:
                self.fault=False
                raise RuntimeError('Previous stats failure')
            self.ss=p.get('wire') in ('ss2022','pq');self.fault=False
            self.proc=subprocess.Popen([self.binary,'run','-config',str(path)],stdin=subprocess.DEVNULL,stdout=self.log or subprocess.DEVNULL,stderr=self.log or subprocess.DEVNULL)
            time.sleep(.5)
            if self.proc.poll() is not None:raise RuntimeError('Xray failed to start (check port and certificate permissions)')
            self.signature=sig;self.configfile=path;self.run_id=str(uuid.uuid4());path=None
        finally:
            if path:path.unlink(missing_ok=True)
def notify_ready():
    address=os.environ.get('NOTIFY_SOCKET')
    if address:
        if address.startswith('@'):address=chr(0)+address[1:]
        with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:sock.sendto(b'READY=1',address)

def validate_local(p,host,port,reality):
    if host and (p.get('host')!=host or p['port']!=port):raise ValueError('Endpoint mismatch')
    if bool(p.get('reality'))!=bool(reality):raise ValueError('Profile mismatch')
    if reality and p['reality']!={k:reality[k] for k in ('sni','pub','sid')}:raise ValueError('REALITY mismatch')

def main():
    p=argparse.ArgumentParser(description='HramServers dedicated node agent')
    for name in ('panel','id','token-file','xray','state'):p.add_argument('--'+name,required=True)
    for name in ('cert','key','reality-file','ca','host','version'):p.add_argument('--'+name)
    p.add_argument('--meter');p.add_argument('--local-ca')
    p.add_argument('--core',choices=['xray','hysteria','sing-box'],default='xray')
    p.add_argument('--port',type=int)
    p.add_argument('--pq',action='store_true')
    p.add_argument('--ss2022',action='store_true')
    p.add_argument('--check',action='store_true')
    a=p.parse_args()
    if a.ss2022 and (a.core!="xray" or a.cert or a.key or a.reality_file):p.error("SS2022 uses AEAD only")
    if not a.ss2022 and not a.reality_file and not (a.cert and a.key):p.error('TLS certificate and key required')
    client=Client(a.panel,a.id,Path(a.token_file).read_text().strip(),a.ca)
    client.version=a.version or ''
    factory=Runner
    if a.core=='hysteria':
        from hysteria_agent import HysteriaRunner
        factory=HysteriaRunner
    if a.core=='sing-box':
        from tuic_agent import TuicRunner
        runner=TuicRunner(a.xray,a.cert,a.key,a.state,meter=a.meter,ca=a.local_ca)
    else:runner=factory(a.xray,a.cert,a.key,a.state)
    if a.pq:
        if a.ss2022 or a.reality_file or a.core!='xray' or not a.cert or not a.key:raise SystemExit('PQ requires Xray TLS')
        pair=local_pq(runner.binary,runner.directory,client.token)
        runner.pq=pair['seed'];client.pq=pair['client']
    if a.reality_file:runner.reality=json.loads(Path(a.reality_file).read_text())
    cached=None;last=0;rev='';error='';ready=False;verified=''
    try:
        while True:
            try:
                current=client.config()
                try:
                    if {'hy2':'hysteria','tuic':'sing-box','anytls':'sing-box'}.get(current.get('wire'),'xray')!=a.core:raise ValueError('Core mismatch')
                    if a.pq!=(current.get('wire')=='pq'):raise ValueError('PQ profile mismatch')
                    if a.ss2022!=(current.get('wire')=='ss2022'):raise ValueError('Profile mismatch')
                    validate_local(current,a.host,a.port,runner.reality)
                except (ValueError,KeyError):
                    cached=None;runner.stop()
                    client.runtime='error'
                    client.report('','Endpoint, transport or core mismatch')
                    raise SystemExit('Endpoint, transport or core mismatch')
                cached=current;last=time.monotonic();error=''
            except urllib.error.HTTPError as e:
                if e.code in (401,403):cached=None;runner.stop()
                error='Panel HTTP '+str(e.code)
            except Exception:error='HTTPS or configuration check failed'
            if cached and time.monotonic()-last<90:
                try:
                    if verified!=cached['revision']:
                        runner.apply(cached,check_only=True)
                        verified=cached['revision']
                    if a.check:return
                    runner.apply(cached);rev=cached['revision']
                    client.runtime='running' if runner.proc and runner.proc.poll() is None else ('idle' if cached['enabled'] else 'disabled')
                except Exception:
                    runner.stop();rev='';error=a.core+' configuration or startup failed';client.runtime='error'
            else:
                runner.stop();rev='';client.runtime='error'
            try:
                runner.flush(client,rev,error)
                if not ready and rev and not error:notify_ready();ready=True
            except Exception:
                if a.pq:
                    runner.stop();cached=None
                if (a.core!='xray' or a.ss2022) and runner.fault:
                    runner.stop();rev='';client.runtime='error'
                    try:client.report('','Traffic statistics unavailable')
                    except Exception:pass
                if not ready:raise SystemExit('Initial report failed')
            if not ready:raise SystemExit(error or 'No healthy configuration')
            time.sleep(15)
    finally:runner.stop()
if __name__=='__main__':main()
