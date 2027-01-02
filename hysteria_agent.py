"""Hysteria 2 child process and authenticated cumulative counters."""
import hashlib,http.client,json,os,secrets,socket,subprocess,tempfile,time,uuid
from pathlib import Path
from node_agent import Runner

BLOCKED=('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
         '172.16.0.0/12','192.0.0.0/24','192.168.0.0/16','198.18.0.0/15','224.0.0.0/4',
         '240.0.0.0/4','::/128','::1/128','fc00::/7','fe80::/10','ff00::/8','64:ff9b::/96')

def policy():
    return ['reject('+ip+')' for ip in BLOCKED]+['direct(all)']

def username(password):
    return hashlib.sha256(('hy2:'+password).encode()).hexdigest()[:24]

class HysteriaRunner(Runner):
    fault=False
    def stats(self):
        conn=http.client.HTTPConnection('127.0.0.1',self.stats_port,timeout=2)
        try:
            conn.request('GET','/traffic',headers={'Authorization':self.secret})
            r=conn.getresponse()
            if r.status!=200:raise RuntimeError('Statistics unavailable')
            data=json.loads(r.read(16*1024*1024))
            if not isinstance(data,dict):raise ValueError('Statistics malformed')
            return data
        finally:conn.close()

    def collect(self):
        if not self.proc:return
        self.fault=True
        if self.proc.poll() is not None:raise RuntimeError('Hysteria exited')
        for name,counts in self.stats().items():
            customer=self.owners[name]
            key=(self.run_id,customer)
            entry=self.pending.setdefault(key,dict(run=self.run_id,customer=customer,up=0,down=0))
            for src,dst in [('tx','up'),('rx','down')]:
                value=counts[src]
                if type(value)!=int or value<entry[dst]:raise ValueError('Invalid cumulative counter')
                entry[dst]=value
        if self.pending:self.persist()
        self.fault=False

    def stop(self):
        try:self.collect()
        except Exception:self.fault=True
        proc,self.proc=self.proc,None
        self.signature=''
        if proc and proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)

    def apply(self,p,check_only=False):
        if p.get('wire')!='hy2' or p.get('reality') or not self.cert or not self.key:
            self.stop()
            raise ValueError('Hysteria requires TLS')
        now=int(time.time())
        users=[u for u in p['users'] if p['enabled'] and u['expires']>now]
        if check_only:
            # A separate loopback instance checks even an idle node before readiness.
            probe=HysteriaRunner(self.binary,self.cert,self.key,self.directory,listen='127.0.0.1')
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                s.bind(('127.0.0.1',0));port=s.getsockname()[1]
            try:probe.launch(port,[dict(id=str(uuid.uuid4()),customer=str(uuid.uuid4()))])
            finally:probe.stop()
            return
        signature=(p['revision'],tuple(u['id'] for u in users))
        if self.signature==signature and self.proc and self.proc.poll() is None:return
        self.stop()
        if not users:return
        self.launch(p['port'],users)
        self.signature=signature

    def launch(self,port,users):
        self.run_id=str(uuid.uuid4())
        self.secret=secrets.token_hex(32)
        self.owners={username(u['id']):u['customer'] for u in users}
        if len(self.owners)!=len(users):raise ValueError('Duplicate account')
        config=dict(listen=f'{self.listen}:{port}',tls=dict(cert=str(self.cert),key=str(self.key),sniGuard='strict'),
            auth=dict(type='userpass',userpass={username(u['id']):u['id'] for u in users}),
            acl=dict(inline=policy()),trafficStats=dict(listen=f'127.0.0.1:{self.stats_port}',secret=self.secret))
        fd,path=tempfile.mkstemp(dir=self.directory,suffix='.json')
        try:
            with os.fdopen(fd,'w') as f:json.dump(config,f)
            self.proc=subprocess.Popen([self.binary,'server','--disable-update-check','-c',path],
                cwd=self.directory,stdout=subprocess.DEVNULL,stderr=self.log or subprocess.DEVNULL,stdin=subprocess.DEVNULL)
            for _ in range(80):
                time.sleep(.08)
                if self.proc.poll() is not None:break
                try:self.stats()
                except OSError:continue
                time.sleep(.15)
                if self.proc.poll() is None:
                    self.fault=False
                    return
                break
            raise RuntimeError('Hysteria startup failed')
        except BaseException:
            self.stop()
            raise
        finally:Path(path).unlink(missing_ok=True)
