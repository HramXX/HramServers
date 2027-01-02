"""TUIC v5 and AnyTLS entry points with a private, per-account Hysteria accounting hop."""
import json,secrets,socket,subprocess,threading,time,uuid
from pathlib import Path
from hysteria_agent import HysteriaRunner,username

def local_port():
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1',0))
        return sock.getsockname()[1]

def build(p,users,local,port,listen,cert,key,ca):
    tls=dict(enabled=True,server_name=p['host'],alpn=['h3'])
    if ca:tls['certificate_path']=str(ca)
    inbound=dict(type='tuic',listen=listen,listen_port=p['port'],users=[],zero_rtt_handshake=False,
                 tls=dict(enabled=True,certificate_path=str(cert),key_path=str(key),alpn=['h3'],min_version='1.3'))
    if p['wire']=='anytls':
        inbound['type']='anytls'
        del inbound['zero_rtt_handshake'],inbound['tls']['alpn']
    rules=[];outbounds=[]
    for user,route in zip(users,local,strict=True):
        tag=username(route['id'])
        if p['wire']=='anytls':inbound['users'].append(dict(name=tag,password=user['id']))
        else:inbound['users'].append(dict(name=tag,uuid=user['id'],password=user['password']))
        rules.append(dict(auth_user=[tag],action='route',outbound=tag))
        outbounds.append(dict(type='hysteria2',tag=tag,server='127.0.0.1',server_port=port,
                              password=tag+':'+route['id'],tls=tls))
    rules.append(dict(action='reject'))
    return dict(log=dict(disabled=True),inbounds=[inbound],outbounds=outbounds,route=dict(rules=rules))

class TuicRunner(HysteriaRunner):
    def __init__(self,binary,cert,key,directory,listen='0.0.0.0',*,meter,ca=None):
        super().__init__(meter,cert,key,directory,listen='127.0.0.1')
        self.front=None
        self.public=listen
        self.sing=str(Path(binary).resolve())
        self.ca=ca
        self.watch=None
        self.counter_lock=threading.Lock()
        self.last_counts={}
        self.failed=False

    def stats(self):
        with self.counter_lock:
            data=super().stats()
            if self.last_counts.keys()-data.keys():raise ValueError('Missing counters')
            for name,counts in data.items():
                if name not in self.owners:raise ValueError('Unknown counter')
                for direction in ('tx','rx'):
                    v=counts[direction]
                    if type(v)!=int or not self.last_counts.get(name,{}).get(direction,0)<=v<=10**15:
                        raise ValueError('Invalid counter')
            self.last_counts=data
            return data

    def monitor(self):
        while not self.done.wait(1):
            try:
                if self.proc.poll() is not None or self.front.poll() is not None:raise RuntimeError()
                self.stats()
            except Exception:
                self.failed=True
                if self.front.poll() is None:self.front.terminate()
                return

    def collect(self):
        if self.failed:
            self.fault=True
            raise RuntimeError('sing-box statistics unavailable')
        try:super().collect()
        except Exception:
            self.failed=True
            if self.front and self.front.poll() is None:self.front.terminate()
            raise

    def stop(self):
        if self.watch:
            self.done.set();self.watch.join(timeout=4);self.watch=None
        if self.front:
            if self.front.poll() is None:
                self.front.terminate()
                try:self.front.wait(timeout=4)
                except subprocess.TimeoutExpired:self.front.kill();self.front.wait()
            self.front=None
        self.failed=False
        super().stop()
        self.failed=False

    def apply(self,p,check_only=False):
        if p.get('wire') not in ('tuic','anytls') or p.get('reality') or not self.cert or not self.key:
            self.stop()
            raise ValueError('sing-box requires TLS')
        now=int(time.time())
        users=[u for u in p['users'] if p['enabled'] and u['expires']>now]
        if not users and not check_only:
            self.stop();return
        if not users:
            users=[dict(id=str(uuid.uuid4()),password=secrets.token_hex(24),customer=str(uuid.uuid4()))]
        signature=(p['revision'],tuple(u['id'] for u in users))
        if not check_only and self.signature==signature and self.front:
            if self.failed or self.front.poll() is not None:
                self.stop();raise RuntimeError('sing-box stopped')
            return
        port=local_port()
        local=[dict(id=secrets.token_hex(24),customer=u['customer']) for u in users]
        raw=json.dumps(build(p,users,local,port,self.public,self.cert,self.key,self.ca)).encode()
        if check_only:
            subprocess.run([self.sing,'check','-c','stdin'],input=raw,capture_output=True,timeout=20,check=True)
            return
        self.stop()
        try:
            self.last_counts={}
            self.launch(port,local)
            for attempt in range(11):
                try:
                    self.front=subprocess.Popen([self.sing,'run','-c','stdin'],cwd=self.directory,stdin=subprocess.PIPE,
                                                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    break
                except PermissionError as e:
                    if getattr(e,'winerror',None)!=32 or attempt==10:raise
                    time.sleep(.4)
            self.front.stdin.write(raw);self.front.stdin.close()
            time.sleep(.8)
            if self.front.poll() is not None:raise RuntimeError('sing-box failed to start')
            self.signature=signature
            self.done=threading.Event()
            self.watch=threading.Thread(target=self.monitor,daemon=True)
            self.watch.start()
        except BaseException:
            self.stop();raise
